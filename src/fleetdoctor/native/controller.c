#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>

extern char **environ;

enum { FRAME_MAX = 70000, PYTHON_FD = 198, STATE_FD = 199, SOURCES = 7 };
static volatile sig_atomic_t stopped;


static void stop_handler(int signum) {
    (void)signum;
    stopped = 1;
}

static int64_t mono_ms(void) {
    struct timespec point;
    if (clock_gettime(CLOCK_MONOTONIC, &point) < 0) abort();
    return point.tv_sec * INT64_C(1000) + point.tv_nsec / INT64_C(1000000);
}

static uint64_t realtime_us(void) {
    struct timespec point;
    if (clock_gettime(CLOCK_REALTIME, &point) < 0) abort();
    return (uint64_t)point.tv_sec * UINT64_C(1000000) + (uint64_t)point.tv_nsec / 1000;
}

static bool transfer(int fd, void *buffer, size_t size, bool writing, int64_t deadline) {
    unsigned char *current = buffer;
    while (size && !stopped) {
        int64_t remaining = deadline - mono_ms();
        if (remaining <= 0) return false;
        struct pollfd watch = {.fd=fd, .events=writing ? POLLOUT : POLLIN};
        int ready = poll(&watch, 1, (int)remaining);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return false;
        ssize_t moved = writing ? send(fd, current, size, MSG_DONTWAIT | MSG_NOSIGNAL)
                                : recv(fd, current, size, MSG_DONTWAIT);
        if (moved < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (moved <= 0) return false;
        current += moved;
        size -= (size_t)moved;
    }
    return size == 0;
}

#include "transport.h"
#include "broker.h"

struct worker {
    int fd;
    pid_t pid;
};

struct fact {
    size_t length;
    char *bytes;
};

static int memory_fd = -1;
static const char *python, *boot_id, *agent_session;
static bool once;

static void encode_u64(unsigned char *bytes, uint64_t value) {
    for (unsigned i = 0; i < 8; i++) bytes[i] = (unsigned char)(value >> ((7 - i) * 8));
}

static bool put_frame(int fd, unsigned char *data, uint32_t size, int64_t deadline) {
    uint32_t prefix = htonl(size);
    return size <= FRAME_MAX && transfer(fd, &prefix, 4, true, deadline) &&
           transfer(fd, data, size, true, deadline);
}

static ssize_t get_frame(int fd, char *data, size_t capacity, int64_t deadline) {
    uint32_t size;
    if (!transfer(fd, &size, 4, false, deadline)) return -1;
    size = ntohl(size);
    if (size > capacity || !transfer(fd, data, size, false, deadline)) return -1;
    return (ssize_t)size;
}

static bool reap_worker(struct worker *worker, int64_t deadline) {
    if (worker->fd >= 0) close(worker->fd);
    worker->fd = -1;
    pid_t pid = worker->pid;
    if (pid <= 0) return true;
    atomic_store(&broker_worker, 0);

    /* Keep the group leader unreaped until the final signal so its PID cannot be reused. */
    (void)kill(-pid, SIGTERM);
    int64_t grace = mono_ms() + 100;
    while (mono_ms() < deadline && mono_ms() < grace) {
        siginfo_t state = {0};
        if (waitid(P_PID, (id_t)pid, &state, WEXITED | WNOHANG | WNOWAIT) == 0 && state.si_pid)
            break;
        (void)poll(NULL, 0, 5);
    }
    (void)kill(-pid, SIGKILL);
    for (;;) {
        pid_t result = waitpid(pid, NULL, WNOHANG);
        if (result == pid || (result < 0 && errno == ECHILD)) {
            do {
                if (kill(-pid, 0) < 0 && errno == ESRCH) {
                    worker->pid = -1;
                    return true;
                }
                (void)poll(NULL, 0, 5);
            } while (mono_ms() < deadline);
            break;
        }
        if (mono_ms() >= deadline) break;
        (void)poll(NULL, 0, 5);
    }
    return false;
}

static bool start_worker(struct worker *worker, int64_t deadline) {
    int fds[2];
    if (stopped || mono_ms() >= deadline || worker->pid > 0 ||
            socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) < 0)
        return false;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], PYTHON_FD);
    posix_spawn_file_actions_adddup2(&actions, memory_fd, STATE_FD);
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attributes, 0);
    char *args[] = {(char *)python, "-P", "-m", "fleetdoctor.native_worker", "198", "199",
        (char *)boot_id, (char *)agent_session, once ? "once" : "continuous", NULL};
    pid_t child;
    int error = posix_spawn(&child, python, &actions, &attributes, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    close(fds[1]);
    if (error) {
        close(fds[0]);
        return false;
    }
    worker->pid = child;
    worker->fd = fds[0];
    atomic_store(&broker_worker, child);
    char ready;
    return get_frame(worker->fd, &ready, 1, deadline) == 1 && ready == 'I';
}

static bool read_marker(struct worker *worker, char expected, int64_t deadline) {
    char output;
    return get_frame(worker->fd, &output, 1, deadline) == 1 && output == expected;
}

static bool publish_partial(struct worker *worker, unsigned char *request, struct fact *facts,
                            int64_t deadline) {
    if (!put_frame(worker->fd, request, 17, deadline)) return false;
    for (unsigned i = 0; i < SOURCES; i++)
        if (!put_frame(worker->fd, (unsigned char *)facts[i].bytes, (uint32_t)facts[i].length, deadline))
            return false;
    return read_marker(worker, 'D', deadline);
}

static bool collect_facts(struct worker *worker, struct fact *facts, int64_t evidence_deadline) {
    unsigned char budget[9] = {'T'};
    encode_u64(budget + 1, (uint64_t)evidence_deadline * UINT64_C(1000000));
    if (!put_frame(worker->fd, budget, sizeof(budget), evidence_deadline)) return false;
    char message[FRAME_MAX];
    for (unsigned i = 0; i <= SOURCES; i++) {
        ssize_t received = get_frame(worker->fd, message, sizeof(message), evidence_deadline);
        if (received <= 0) break;
        if (received == 1 && message[0] == 'D') return true;
        unsigned source = (unsigned char)message[0];
        if (source >= SOURCES || facts[source].length) break;
        struct fact *fact = &facts[source];
        fact->bytes = malloc((size_t)received);
        if (!fact->bytes) break;
        memcpy(fact->bytes, message, (size_t)received);
        fact->length = (size_t)received;
    }
    return false;
}

static bool recover_sample(struct worker *worker, unsigned char *request,
                           struct fact *facts, int64_t deadline) {
    return !stopped && reap_worker(worker, deadline) && start_worker(worker, deadline) &&
           publish_partial(worker, request, facts, deadline);
}

static bool request_sample(struct worker *worker, uint64_t sequence) {
    int64_t startup_deadline = mono_ms() + 1500;
    int64_t hard_deadline = startup_deadline + 1500;
    unsigned char request[17] = {'S'};
    encode_u64(request + 1, sequence);
    encode_u64(request + 9, realtime_us());
    struct fact facts[SOURCES] = {0};
    bool finished = false;
    if (worker->fd >= 0 || start_worker(worker, startup_deadline)) {
        int64_t watch_deadline = mono_ms() + 1250;
        hard_deadline = watch_deadline + 1500;
        char message[9];
        request[0] = 'C';
        if (put_frame(worker->fd, request, 9, watch_deadline) &&
                get_frame(worker->fd, message, sizeof(message), watch_deadline) == 9 && message[0] == 'B') {
            request[0] = 'R';
            memcpy(request + 9, message + 1, 8);
            int64_t started = mono_ms();
            hard_deadline = started + 3000;
            finished = collect_facts(worker, facts, started + 2500);
        } else {
            request[0] = 'W';
        }
    }
    if (!finished) finished = recover_sample(worker, request, facts, hard_deadline);
    if (finished && once) {
        int64_t deadline = mono_ms() + 2250;
        finished = read_marker(worker, 'O', deadline) ||
            (recover_sample(worker, request, facts, deadline) && read_marker(worker, 'O', deadline));
    }
    for (unsigned i = 0; i < SOURCES; i++) free(facts[i].bytes);
    return finished;
}

static bool wait_for_slot(struct worker *worker, int64_t scheduled) {
    while (!stopped) {
        int64_t left = scheduled - mono_ms();
        if (left <= 0) break;
        struct pollfd peer = {.fd=worker->fd, .events=POLLIN};
        // A stopped worker keeps its socket open. Check its child state during
        // the idle window so pending deliveries can resume before the next sample.
        int delay = worker->fd >= 0 && left > 250 ? 250 : (int)left;
        int ready = poll(&peer, 1, delay);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) return false;
        if (!ready) {
            siginfo_t state = {0};
            if (worker->pid <= 0 ||
                    waitid(P_PID, (id_t)worker->pid, &state, WSTOPPED | WNOHANG | WNOWAIT) < 0 ||
                    !state.si_pid)
                continue;
        }
        // A worker can die with a queued upload after reporting collection complete.
        // Restore its delivery state now, while that sample is still fresh.
        int64_t now = mono_ms();
        if (!reap_worker(worker, now + 500)) return false;
        if (!stopped && scheduled - mono_ms() >= 1500 &&
                !start_worker(worker, mono_ms() + 1500) && !reap_worker(worker, mono_ms() + 500))
            return false;
    }
    return true;
}

static bool retire_start_image(const char *pidfile) {
    int initial = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (initial < 0) return false;
    int fd = open(pidfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { close(initial); return false; }
    pid_t next = fork();
    if (next < 0) { close(initial); close(fd); return false; }
    if (next > 0) {
        if (dprintf(fd, "%ld\n", (long)next) < 0) {
            (void)kill(next, SIGKILL);
            _exit(1);
        }
        close(fd);
        _exit(0);
    }
    close(fd);
    struct pollfd parent = {.fd=initial,.events=POLLIN};
    int ready = poll(&parent, 1, 1000);
    close(initial);
    return ready > 0 && (parent.revents & POLLIN);
}

static bool read_id(const char *path, char *id) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t size = read(fd, id, 37);
    close(fd);
    if (size != 37 || id[36] != '\n') return false;
    id[36] = 0;
    return true;
}

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    python = argv[1];
    journal_path = argv[2];
    once = !strcmp(argv[3], "once");
    if (argv[4][0] && !retire_start_image(argv[4])) return 3;
    char boot[38], session[38];
    if (!read_id("/proc/sys/kernel/random/boot_id", boot) ||
            !read_id("/proc/sys/kernel/random/uuid", session))
        return 4;
    boot_id = boot;
    agent_session = session;
    signal(SIGINT, stop_handler);
    signal(SIGTERM, stop_handler);
    signal(SIGPIPE, SIG_IGN);
    memory_fd = memfd_create("fleetdoctor-state", MFD_CLOEXEC);
    if (memory_fd < 0 || curl_global_init(CURL_GLOBAL_DEFAULT) || !start_broker()) return 5;
    struct worker worker = {.fd=-1, .pid=-1};
    int64_t scheduled = mono_ms();
    bool healthy = true;
    uint64_t sequence = 0;
    while (healthy && !stopped) {
        healthy = request_sample(&worker, sequence++);
        if (once || stopped) break;
        if (!healthy && !reap_worker(&worker, mono_ms() + 500)) break;
        int64_t now = mono_ms();
        scheduled += 5000;
        if (scheduled <= now) scheduled = now + 5000;
        healthy = wait_for_slot(&worker, scheduled);
    }
    bool cleaned = reap_worker(&worker, mono_ms() + 500);
    return (healthy || stopped) && cleaned ? 0 : 6;
}
