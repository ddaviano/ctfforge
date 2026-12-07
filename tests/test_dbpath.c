#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/utils.h"

int main(void) {
    char buf[256];
    char small[8];

    setenv("XDG_DATA_HOME", "/tmp/xdgtest", 1);
    setenv("HOME", "/home/budi", 1);
    assert(resolve_db_path(buf, sizeof(buf)) == 1);
    assert(strcmp(buf, "/tmp/xdgtest/ctfforge/ctfforge.db") == 0);

    unsetenv("XDG_DATA_HOME");
    assert(resolve_db_path(buf, sizeof(buf)) == 1);
    assert(strcmp(buf, "/home/budi/.local/share/ctfforge/ctfforge.db") == 0);

    setenv("XDG_DATA_HOME", "relatif/dir", 1);
    assert(resolve_db_path(buf, sizeof(buf)) == 1);
    assert(strcmp(buf, "/home/budi/.local/share/ctfforge/ctfforge.db") == 0);

    setenv("XDG_DATA_HOME", "", 1);
    assert(resolve_db_path(buf, sizeof(buf)) == 1);
    assert(strcmp(buf, "/home/budi/.local/share/ctfforge/ctfforge.db") == 0);

    assert(resolve_db_path(small, sizeof(small)) == 0);

    unsetenv("XDG_DATA_HOME");
    unsetenv("HOME");
    assert(resolve_db_path(buf, sizeof(buf)) == 0);

    printf("Test dbpath... PASSED\n");
    return 0;
}
