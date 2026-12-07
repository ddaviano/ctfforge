#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_HEX_LEN 65

void sha256_hex(const void *data, size_t len, char out_hex[SHA256_HEX_LEN]);
int sha256_equal_ct(const char *a, const char *b);

#endif
