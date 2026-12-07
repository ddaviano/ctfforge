#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../include/utils.h"

static int is_dir(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

int main(void) {
    char base[] = "/tmp/cfXXXXXX";
    char dir[256];
    char path[300];
    char tmp[300];

    char *r = mkdtemp(base);
    assert(r != NULL);

    snprintf(dir, sizeof(dir), "%s/a/b/c", base);
    snprintf(path, sizeof(path), "%s/ctfforge.db", dir);

    assert(is_dir(dir) == 0);
    assert(ensure_parent_dir(path) == 1);
    assert(is_dir(dir) == 1);

    assert(ensure_parent_dir(path) == 1);
    assert(ensure_parent_dir("ctfforge.db") == 1);

    rmdir(dir);
    snprintf(tmp, sizeof(tmp), "%s/a/b", base);
    rmdir(tmp);
    snprintf(tmp, sizeof(tmp), "%s/a", base);
    rmdir(tmp);
    rmdir(base);

    printf("Test ensure_dir... PASSED\n");
    return 0;
}
