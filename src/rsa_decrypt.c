#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include "common.h"

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <private.pem> <input> <output>\n", argv[0]);
        return 2;
    }
    FILE *kf = fopen(argv[1], "rb");
    if (!kf) fatal("cannot open private key");
    EVP_PKEY *pkey = PEM_read_PrivateKey(kf, NULL, pass_cb, NULL);
    fclose(kf);
    if (!pkey) fatal("cannot load private key (wrong passphrase?)");

    size_t in_len;
    unsigned char *in = read_file(argv[2], &in_len);
    if (!in) fatal("cannot read input file");

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (!ctx || EVP_PKEY_decrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0)
        fatal("decryption setup failed");

    size_t out_len = 0;
    if (EVP_PKEY_decrypt(ctx, NULL, &out_len, in, in_len) <= 0)
        fatal("decryption failed");
    unsigned char *out = malloc(out_len);
    if (!out) fatal("out of memory");
    /* Single generic error message on purpose (avoids padding-oracle leaks) */
    if (EVP_PKEY_decrypt(ctx, out, &out_len, in, in_len) <= 0)
        fatal("decryption failed");

    if (!write_file(argv[3], out, out_len)) fatal("cannot write output");
    printf("Decrypted %zu bytes -> %s\n", out_len, argv[3]);

    OPENSSL_cleanse(out, out_len);   /* wipe plaintext from memory */
    free(in); free(out);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return 0;
}