#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void fatal(const char *msg);
unsigned char *read_file(const char *path, size_t *len);
int write_file(const char *path, const unsigned char *buf, size_t len);

/* Passphrase callback: uses RSA_PASSPHRASE env var if set (for automated
   tests only), otherwise prompts securely on the terminal. */
int pass_cb(char *buf, int size, int rwflag, void *userdata);

#endif