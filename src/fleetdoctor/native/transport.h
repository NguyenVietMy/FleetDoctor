#include <curl/curl.h>
#include <pthread.h>

enum { HTTP_REPLY_LIMIT = 16384, WIRE_LIMIT = 65536 };
static pthread_mutex_t delivery_transport = PTHREAD_MUTEX_INITIALIZER;

struct response {
    int error;
    int code;
    char body[HTTP_REPLY_LIMIT];
    size_t length;
};

static size_t bounded_response(char *data, size_t unit, size_t count, void *opaque) {
    struct response *out = opaque;
    if (unit && count > (sizeof(out->body) - out->length) / unit) return 0;
    size_t size = unit * count;
    memcpy(out->body + out->length, data, size);
    out->length += size;
    return size;
}

static int transport_http(struct response *out, const char *url, const char *token,
                          const char *body, size_t length, bool upload) {
    CURL *handle = curl_easy_init();
    if (!handle) return CURLE_FAILED_INIT;
    struct curl_slist *headers = NULL;
    char *authorization = NULL;
    int failure = CURLE_OUT_OF_MEMORY;
    if (asprintf(&authorization, "Authorization: Bearer %s", token) < 0) goto finish;
    const char *lines[] = { authorization, "Content-Type: application/json",
        "X-FleetDoctor-Acknowledgement: checkpoints-v1", NULL };
    for (unsigned i = 0; lines[i] && (upload || i < 1); i++) {
        struct curl_slist *next = curl_slist_append(headers, lines[i]);
        if (!next) goto finish;
        headers = next;
    }
    long timeout = upload ? 2000 : 1000;
#define SET(option, value) do { failure = curl_easy_setopt(handle, option, value); if (failure != CURLE_OK) goto finish; } while (0)
    SET(CURLOPT_URL, url);
    SET(CURLOPT_PROTOCOLS_STR, "http");
    SET(CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    SET(CURLOPT_HTTPHEADER, headers);
    SET(CURLOPT_ACCEPT_ENCODING, "");
    /* A libcurl built without proxy support has no environment proxy behavior. */
    failure = curl_easy_setopt(handle, CURLOPT_PROXY, "");
    if (failure != CURLE_OK && failure != CURLE_NOT_BUILT_IN && failure != CURLE_UNKNOWN_OPTION)
        goto finish;
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_TIMEOUT_MS, timeout);
    SET(CURLOPT_CONNECTTIMEOUT_MS, timeout);
    SET(CURLOPT_WRITEFUNCTION, bounded_response);
    SET(CURLOPT_WRITEDATA, out);
    if (upload) {
        SET(CURLOPT_POST, 1L);
        SET(CURLOPT_POSTFIELDS, body);
        SET(CURLOPT_POSTFIELDSIZE, (long)length);
    }
#undef SET
    failure = curl_easy_perform(handle);
    long status = 0;
    if (curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK)
        out->code = (int)status;
finish:
    curl_slist_free_all(headers);
    free(authorization);
    curl_easy_cleanup(handle);
    return failure;
}

static void transport_request(int fd, char *packet, size_t size) {
    struct response response = {.error=CURLE_BAD_FUNCTION_ARGUMENT};
    char *end = packet + size;
    char *method_end = memchr(packet, 0, size);
    if (!method_end) goto reply;
    bool upload = !strcmp(packet, "@upload");
    if (!upload && strcmp(packet, "@watch")) goto reply;
    char *url = method_end + 1;
    char *url_end = memchr(url, 0, (size_t)(end - url));
    if (!url_end) goto reply;
    char *token = url_end + 1;
    char *token_end = memchr(token, 0, (size_t)(end - token));
    if (!token_end || token == token_end || strpbrk(token, "\r\n")) goto reply;
    char *body = token_end + 1;
    size_t length = (size_t)(end - body);
    if (length > WIRE_LIMIT || (!upload && length)) goto reply;
    if (upload && pthread_mutex_trylock(&delivery_transport)) {
        response.error = CURLE_OPERATION_TIMEDOUT;
        goto reply;
    }
    response.error = transport_http(&response, url, token, body, length, upload);
    if (response.error != CURLE_OK && response.code < 400)
        fprintf(stderr, "collector HTTP transport failed: %s\n", curl_easy_strerror((CURLcode)response.error));
    if (upload) pthread_mutex_unlock(&delivery_transport);
    /* Preserve a terminal/retry HTTP status when its response body was excessive. */
    if (response.code >= 400) {
        response.error = CURLE_OK;
        response.length = 0;
    }
reply:;
    int status[2] = {response.error, response.code};
    struct iovec parts[] = {
        {.iov_base=status,.iov_len=sizeof(status)},
        {.iov_base=response.body,.iov_len=response.length},
    };
    struct msghdr packet_out = {.msg_iov=parts,.msg_iovlen=2};
    (void)sendmsg(fd, &packet_out, MSG_NOSIGNAL);
}
