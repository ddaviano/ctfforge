#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../include/ingest.h"

int main(void) {
    char src[] = "/tmp/cfsrcXXXXXX";
    char dst1[] = "/tmp/cfdstXXXXXX";
    char dst2[] = "/tmp/cfdstXXXXXX";
    char url[300];

    int fd = mkstemp(src);
    assert(fd >= 0);
    ssize_t w = write(fd, "rahasia", 7);
    assert(w == 7);
    close(fd);

    fd = mkstemp(dst1);
    assert(fd >= 0);
    close(fd);
    snprintf(url, sizeof(url), "file://%s", src);
    assert(download_file(url, dst1) == 0);
    assert(access(dst1, F_OK) != 0);

    fd = mkstemp(dst2);
    assert(fd >= 0);
    close(fd);
    snprintf(url, sizeof(url), "FILE://%s", src);
    assert(download_file(url, dst2) == 0);
    assert(access(dst2, F_OK) != 0);

    remove(src);
    printf("Test scheme... PASSED\n");
    return 0;
}
