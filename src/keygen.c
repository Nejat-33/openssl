#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include "common.h"

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <2048|3072> <output_dir>\n", argv[0]);
        return 2;
    }
    int bits = atoi(argv[1]);
    if (bits != 2048 && bits != 3072) fatal("key size must be 2048 or 3072");

    char priv_path[512], pub_path[512];
    snprintf(priv_path, sizeof priv_path, "%s/private.pem", argv[2]);
    snprintf(pub_path,  sizeof pub_path,  "%s/public.pem",  argv[2]);

    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits);
    if (!pkey) fatal("key generation failed");

    /* Private key: created with mode 0600, refuses to overwrite (O_EXCL) */
    int fd = open(priv_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) fatal("cannot create private.pem (already exists?)");
    FILE *f = fdopen(fd, "wb");
    if (!f) fatal("fdopen failed");

    /* Encrypted PKCS#8: PBES2 + PBKDF2 + AES-256-CBC */
    if (!PEM_write_PKCS8PrivateKey(f, pkey, EVP_aes_256_cbc(),
                                   NULL, 0, pass_cb, NULL)) {
        fclose(f); unlink(priv_path);
        fatal("writing private key failed");
    }
    fclose(f);

    f = fopen(pub_path, "wb");
    if (!f || !PEM_write_PUBKEY(f, pkey)) fatal("writing public key failed");
    fclose(f);

    printf("Generated RSA-%d key pair:\n  %s (encrypted, mode 600)\n  %s\n",
           bits, priv_path, pub_path);
    EVP_PKEY_free(pkey);
    return 0;
}