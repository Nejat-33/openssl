#include <openssl/pem.h>
#include <openssl/err.h>
#include "common.h"

void fatal(const char *msg) {
    fprintf(stderr, "Error: %s\n", msg);
    ERR_clear_error();   /* don't leak detailed crypto errors */
    exit(1);
}

unsigned char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    if (sz < 0) { fclose(f); return NULL; }
    unsigned char *buf = malloc(sz ? (size_t)sz : 1);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    *len = (size_t)sz;
    return buf;
}

int write_file(const char *path, const unsigned char *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    int ok = fwrite(buf, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

int pass_cb(char *buf, int size, int rwflag, void *userdata) {
    const char *env = getenv("RSA_PASSPHRASE");
    if (env) {
        size_t n = strlen(env);
        if (n > (size_t)size) return 0;
        memcpy(buf, env, n);
        return (int)n;
    }
    return PEM_def_callback(buf, size, rwflag, userdata); /* hidden prompt */
}