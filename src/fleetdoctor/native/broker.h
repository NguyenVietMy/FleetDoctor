#include <stddef.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <fcntl.h>

enum { BROKER_REQUEST = 81920, BROKER_ARGS = 48 };
static const char *journal_path;
static atomic_int broker_worker;
static int listener = -1;

static int send_result(int client, int value, const int *fds, size_t count) {
    char control[CMSG_SPACE(sizeof(int) * 3)] = {0};
    struct iovec vector = {.iov_base=&value, .iov_len=sizeof(value)};
    struct msghdr message = {.msg_iov=&vector, .msg_iovlen=1};
    if (count) {
        message.msg_control = control;
        message.msg_controllen = CMSG_SPACE(sizeof(int) * count);
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int) * count);
        memcpy(CMSG_DATA(header), fds, sizeof(int) * count);
    }
    return sendmsg(client, &message, MSG_NOSIGNAL) == (ssize_t)sizeof(value) ? 0 : -1;
}

static char **c_locale_environment(void) {
    size_t count = 0;
    while (environ[count]) count++;
    char **env = malloc((count + 2) * sizeof(*env));
    if (!env) return NULL;
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        if (strncmp(environ[i], "LC_ALL=", sizeof("LC_ALL=") - 1)) env[used++] = environ[i];
    }
    env[used++] = "LC_ALL=C";
    env[used] = NULL;
    return env;
}

static int start_probe(char **args, char **env, pid_t group, pid_t *child, int out[2], int err[2]) {
    int error;
    if (pipe2(out, O_CLOEXEC) < 0 || pipe2(err, O_CLOEXEC) < 0) return errno;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, err[1], STDERR_FILENO);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attr, group);
    if (!strcmp(args[0], "journalctl"))
        error = posix_spawn(child, journal_path, &actions, &attr, args, env);
    else
        error = posix_spawnp(child, args[0], &actions, &attr, args, env);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

static void *serve_probe(void *opaque) {
    int client = *(int *)opaque;
    free(opaque);
    struct ucred peer;
    socklen_t length = sizeof(peer);
    int out[2] = {-1, -1}, err[2] = {-1, -1}, pidfd = -1;
    pid_t worker = atomic_load(&broker_worker);
    pid_t child = -1;
    char request[BROKER_REQUEST];
    struct timeval timeout = {.tv_sec=1};
    (void)setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    if (worker <= 0 || getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &length) < 0 ||
        peer.pid != worker || peer.uid != getuid()) {
        (void)send_result(client, EACCES, NULL, 0);
        goto finish;
    }

    ssize_t size = recv(client, request, sizeof(request), MSG_TRUNC);
    if (size > 0 && size <= BROKER_REQUEST && request[0] == '@') {
        transport_request(client, request, (size_t)size);
        goto finish;
    }
    if (size <= 0 || size > BROKER_REQUEST || request[size - 1] != '\0') {
        (void)send_result(client, EINVAL, NULL, 0);
        goto finish;
    }
    char *args[BROKER_ARGS + 1];
    unsigned nargs = 0;
    const char locale_flag[] = "!LC_ALL=C";
    bool c_locale = (size_t)size >= sizeof(locale_flag) &&
                    memcmp(request, locale_flag, sizeof(locale_flag)) == 0;
    char *argv_start = request + (c_locale ? sizeof(locale_flag) : 0);
    for (char *field = argv_start; field < request + size; field += strlen(field) + 1) {
        if (nargs == BROKER_ARGS) {
            (void)send_result(client, E2BIG, NULL, 0);
            goto finish;
        }
        args[nargs++] = field;
    }
    args[nargs] = NULL;
    if (nargs < 2 || (strcmp(args[0], "ip") && strcmp(args[0], "ping") &&
        strcmp(args[0], "resolvectl") && strcmp(args[0], "journalctl"))) {
        (void)send_result(client, EACCES, NULL, 0);
        goto finish;
    }
    char **env = c_locale ? c_locale_environment() : environ;
    if (!env) {
        (void)send_result(client, ENOMEM, NULL, 0);
        goto finish;
    }
    int error = start_probe(args, env, worker, &child, out, err);
    if (c_locale) free(env);
    if (error) {
        (void)send_result(client, error, NULL, 0);
        goto finish;
    }
    close(out[1]); out[1] = -1;
    close(err[1]); err[1] = -1;
    pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    if (pidfd < 0) {
        (void)kill(child, SIGKILL);
        (void)send_result(client, errno, NULL, 0);
        goto finish;
    }
    int received[] = {out[0], err[0], pidfd};
    if (send_result(client, 0, received, 3) < 0) (void)kill(child, SIGKILL);
    close(out[0]); out[0] = -1;
    close(err[0]); err[0] = -1;
    int wait_status;
    pid_t finished;
    do {
        finished = waitpid(child, &wait_status, 0);
    } while (finished < 0 && errno == EINTR);
    child = -1;
    int status = finished < 0 ? 127 : WIFEXITED(wait_status) ? WEXITSTATUS(wait_status)
                                                           : -WTERMSIG(wait_status);
    (void)send_result(client, status, NULL, 0);

finish:
    if (child > 0) (void)waitpid(child, NULL, 0);
    for (unsigned i = 0; i < 2; i++) {
        if (out[i] >= 0) close(out[i]);
        if (err[i] >= 0) close(err[i]);
    }
    if (pidfd >= 0) close(pidfd);
    close(client);
    return NULL;
}

static void *broker_loop(void *unused) {
    (void)unused;
    while (!stopped) {
        int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int *owned = malloc(sizeof(*owned));
        pthread_t thread;
        if (!owned) { close(client); continue; }
        *owned = client;
        if (pthread_create(&thread, NULL, serve_probe, owned) != 0) {
            free(owned);
            close(client);
        } else {
            pthread_detach(thread);
        }
    }
    return NULL;
}

static bool start_broker(void) {
    struct sockaddr_un addr = {.sun_family=AF_UNIX};
    int count = snprintf(addr.sun_path+1, sizeof(addr.sun_path)-1, "fd16-product-%ld", (long)getpid());
    if (count < 1 || (size_t)count >= sizeof(addr.sun_path)-1) return false;
    listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0) return false;
    if (bind(listener, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path)+1+count) < 0 ||
        listen(listener, 8) < 0 || setenv("FLEETDOCTOR_PROBE_SOCKET", addr.sun_path+1, 1) < 0)
        return false;
    pthread_t thread;
    if (pthread_create(&thread, NULL, broker_loop, NULL) != 0) return false;
    return pthread_detach(thread) == 0;
}
