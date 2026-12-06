#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct sd_journal sd_journal;
static int (*journal_open)(sd_journal **, int);
static void (*journal_close)(sd_journal *);
static int (*journal_system_files)(sd_journal *);
static int (*journal_runtime_files)(sd_journal *);
static int (*journal_match)(sd_journal *, const void *, size_t);
static int (*journal_time_seek)(sd_journal *, uint64_t);
static int (*journal_cursor_seek)(sd_journal *, const char *);
static int (*journal_next)(sd_journal *);
static int (*journal_cursor_is)(sd_journal *, const char *);
static int (*journal_cursor_get)(sd_journal *, char **);
static int (*journal_realtime_get)(sd_journal *, uint64_t *);
static int (*journal_data_get)(sd_journal *, const char *, const void **, size_t *);

static bool bind_symbols(void *systemd) {
#define BIND(pointer, suffix) do { pointer = dlsym(systemd, "sd_journal_" suffix); if (!pointer) return false; } while (0)
    BIND(journal_open, "open");
    BIND(journal_close, "close");
    BIND(journal_system_files, "has_persistent_files");
    BIND(journal_runtime_files, "has_runtime_files");
    BIND(journal_match, "add_match");
    BIND(journal_time_seek, "seek_realtime_usec");
    BIND(journal_cursor_seek, "seek_cursor");
    BIND(journal_next, "next");
    BIND(journal_cursor_is, "test_cursor");
    BIND(journal_cursor_get, "get_cursor");
    BIND(journal_realtime_get, "get_realtime_usec");
    BIND(journal_data_get, "get_data");
#undef BIND
    return true;
}

static void json_string(const unsigned char *start, size_t count) {
    putchar('"');
    for (size_t i=0; i<count; i++) {
        unsigned char byte=start[i];
        if (byte=='"' || byte=='\\') {
            putchar('\\');
            putchar(byte);
        } else if (byte<32) {
            printf("\\u%04x", (unsigned)byte);
        } else {
            putchar(byte);
        }
    }
    putchar('"');
}

static int run_query(sd_journal *journal, const char *boot, const char *cursor, uint64_t since) {
    char match[42]="_BOOT_ID=";
    size_t offset=9;
    for (size_t i=0; boot[i]; i++) {
        if (boot[i]=='-') continue;
        if (offset >= sizeof(match)-1 || !strchr("0123456789abcdef",boot[i])) return 2;
        match[offset++]=boot[i];
    }
    match[offset]='\0';
    if (offset != sizeof(match)-1 || journal_match(journal, match, 0) < 0 ||
            journal_match(journal, "_TRANSPORT=kernel", 0) < 0) return 2;

    if (cursor) {
        if (journal_cursor_seek(journal,cursor)<0 || journal_next(journal)<=0 ||
                journal_cursor_is(journal,cursor)<=0) {
            fputs("kernel journal cursor unavailable\n", stderr);
            return 1;
        }
    } else if (journal_time_seek(journal,since)<0) {
        return 2;
    }
    for (unsigned record=0; record<65; record++) {
        int advanced=journal_next(journal);
        if (advanced==0) return 0;
        if (advanced<0) return 2;
        char *key=NULL;
        uint64_t timestamp=0;
        const void *data=NULL;
        size_t size=0;
        if (journal_cursor_get(journal,&key)<0 || journal_realtime_get(journal,&timestamp)<0) {
            free(key);
            return 2;
        }
        if (journal_data_get(journal,"MESSAGE",&data,&size)<0 || size<8) {
            free(key);
            return 2;
        }
        fputs("{\"_BOOT_ID\":", stdout);
        json_string((const unsigned char *)match+9, 32);
        fputs(",\"__CURSOR\":", stdout);
        json_string((const unsigned char *)key,strlen(key));
        printf(",\"__REALTIME_TIMESTAMP\":\"%" PRIu64 "\",\"MESSAGE\":",timestamp);
        json_string((const unsigned char *)data+8, size-8);
        fputs("}\n", stdout);
        free(key);
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *boot=NULL, *cursor=NULL, *timestamp=NULL;
    for (int arg=1; arg<argc; arg++) {
        if (strncmp(argv[arg],"--boot=",7)==0) boot=argv[arg]+7;
        else if (strcmp(argv[arg],"--after-cursor")==0 && arg+1<argc) cursor=argv[++arg];
        else if (strncmp(argv[arg],"--since=@",9)==0) timestamp=argv[arg]+9;
    }
    if (!boot || (!!cursor == !!timestamp)) return 2;
    void *systemd=dlopen("libsystemd.so.0",RTLD_LAZY|RTLD_LOCAL);
    if (!systemd || !bind_symbols(systemd)) return 2;
    sd_journal *journal=NULL;
    int opened=journal_open(&journal,5);
    if (opened<0) return 2;
    int result;
    if (journal_system_files(journal)<=0 && journal_runtime_files(journal)<=0) {
        fputs("no system journal files accessible\n",stderr);
        result=1;
    } else {
        uint64_t since=0;
        if (timestamp) since=(uint64_t)(strtod(timestamp,NULL)*1000000);
        result=run_query(journal,boot,cursor,since);
    }
    journal_close(journal);
    return result;
}