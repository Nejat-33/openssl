#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include "common.h"

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <public.pem> <input> <output>\n", argv[0]);
        return 2;
    }
    FILE *kf = fopen(argv[1], "rb");
    if (!kf) fatal("cannot open public key");
    EVP_PKEY *pkey = PEM_read_PUBKEY(kf, NULL, NULL, NULL);
    fclose(kf);
    if (!pkey) fatal("invalid public key");

    size_t in_len;
    unsigned char *in = read_file(argv[2], &in_len);
    if (!in) fatal("cannot read input file");

    /* OAEP limit = key_bytes - 2*hash_len - 2  (190 for 2048, 318 for 3072) */
    int key_bytes = EVP_PKEY_get_size(pkey);
    size_t max_len = (size_t)key_bytes - 2 * 32 - 2;
    if (in_len > max_len) {
        fprintf(stderr, "Error: input is %zu bytes; max for this key is %zu.\n"
                        "Use hybrid encryption (AES + RSA) for larger data.\n",
                in_len, max_len);
        return 1;
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (!ctx || EVP_PKEY_encrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0)
        fatal("encryption setup failed");

    size_t out_len = 0;
    if (EVP_PKEY_encrypt(ctx, NULL, &out_len, in, in_len) <= 0)
        fatal("size query failed");
    unsigned char *out = malloc(out_len);
    if (!out || EVP_PKEY_encrypt(ctx, out, &out_len, in, in_len) <= 0)
        fatal("encryption failed");

    if (!write_file(argv[3], out, out_len)) fatal("cannot write output");
    printf("Encrypted %zu bytes -> %zu bytes (%s)\n", in_len, out_len, argv[3]);

    free(in); free(out);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return 0;
}