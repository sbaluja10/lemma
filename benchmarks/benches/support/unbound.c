// Public libunbound API only. Keep the result layout and ownership in C.
#include <unbound.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int option(struct ub_ctx *ctx, const char *key, const char *value) {
    int error = ub_ctx_set_option(ctx, key, value);
    if (error) fprintf(stderr, "%s %s: %s\n", key, value, ub_strerror(error));
    return error;
}

struct ub_ctx *bench_create(uint16_t port, int threaded, int full_name) {
    struct ub_ctx *ctx = ub_ctx_create();
    if (!ctx) return NULL;
    char addr[32];
    snprintf(addr, sizeof(addr), "127.0.0.1@%u", (unsigned)port);
    // No system resolv.conf, public hints, validator, or non-loopback egress.
    if ((threaded && ub_ctx_async(ctx, 1)) ||
        (full_name && option(ctx, "qname-minimisation:", "no")) ||
        option(ctx, "module-config:", "iterator") ||
        option(ctx, "do-ip6:", "no") ||
        option(ctx, "outgoing-interface:", "127.0.0.1") ||
        option(ctx, "do-not-query-localhost:", "no") ||
        option(ctx, "do-not-query-address:", "0.0.0.0/2") ||
        option(ctx, "do-not-query-address:", "64.0.0.0/3") ||
        option(ctx, "do-not-query-address:", "96.0.0.0/4") ||
        option(ctx, "do-not-query-address:", "112.0.0.0/5") ||
        option(ctx, "do-not-query-address:", "120.0.0.0/6") ||
        option(ctx, "do-not-query-address:", "124.0.0.0/7") ||
        option(ctx, "do-not-query-address:", "126.0.0.0/8") ||
        option(ctx, "do-not-query-address:", "128.0.0.0/1") ||
        ub_ctx_set_stub(ctx, ".", addr, 0)) {
        ub_ctx_delete(ctx);
        return NULL;
    }
    return ctx;
}

struct completion {
    int error;
    struct ub_result *answer;
};

static void completed(void *data, int error, struct ub_result *reply) {
    struct completion *result = data;
    result->error = error;
    result->answer = reply;
}

int bench_query(struct ub_ctx *ctx, int threaded, const char *name, int type, uint8_t *out) {
    struct completion reply = {0};
    if (threaded) {
        int err = ub_resolve_async(ctx, name, type, 1, &reply, completed, NULL);
        // Wait for this one callback before its stack storage expires.
        if (err || ub_wait(ctx)) abort();
    } else {
        reply.error = ub_resolve(ctx, name, type, 1, &reply.answer);
    }
    if (reply.error || !reply.answer) {
        fprintf(stderr, "libunbound: %s\n", ub_strerror(reply.error));
        return -1;
    }
    struct ub_result *result = reply.answer;
    int status = -1;
    int length = type == 1 ? 4 : 16;
    if (result->rcode == 3 && !result->havedata && result->nxdomain) status = 3;
    else if (result->rcode == 0 && !result->havedata) status = 2;
    else if (result->rcode == 0 && result->data && result->data[0] &&
             !result->data[1] && result->len[0] == length) {
        memcpy(out, result->data[0], length);
        status = 1;
    }
    if (status < 0) fprintf(stderr, "Unexpected reply for %s, RCODE %d\n", name, result->rcode);
    ub_resolve_free(result);
    return status;
}
