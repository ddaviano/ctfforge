#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sqlite3.h>
#include "../src/cli.c"

int main(void) {
    db_init(":memory:");
    db_seed_if_empty();

    char *a1[] = {"ctfforge", "list", NULL};
    assert(list(2, a1) == 0);
    char *a2[] = {"ctfforge", "list", "-c", "pwn", NULL};
    assert(list(4, a2) == 0);
    char *a3[] = {"ctfforge", "list", "-c", "rev", "-y", "2024", NULL};
    assert(list(6, a3) == 0);
    char *a4[] = {"ctfforge", "list", "buffer", NULL};
    assert(list(3, a4) == 0);
    char *a5[] = {"ctfforge", "list", "-c", "pwn", "stack", NULL};
    assert(list(5, a5) == 0);
    
    // Error paths
    char *a6[] = {"ctfforge", "list", "-c", "web", NULL};
    assert(list(4, a6) == 1);
    char *a7[] = {"ctfforge", "list", "-y", "1999", NULL};
    assert(list(4, a7) == 1);
    char *a8[] = {"ctfforge", "list", "-y", "abc", NULL};
    assert(list(4, a8) == 1);
    char *a9[] = {"ctfforge", "list", "--unknown", NULL};
    assert(list(3, a9) == 1);
 
    char *c1[] = {"ctfforge", "add", "-n", "Test Chal", "-e", "Test Ev", "-c", "pwn", "-y", "2023", "-p", "path/test"};
    assert(cmd_add(12, c1) == 0);
 
    char *c2[] = {"ctfforge", "show", "1"};
    assert(cmd_show(3, c2) == 0);
    
    char *c3[] = {"ctfforge", "show", "999"};
    assert(cmd_show(3, c3) == 0); 

    // ctfforge_cli() routing
    char *b0[] = {"ctfforge", NULL};
    assert(ctfforge_cli(1, b0) == 0);
    char *b1[] = {"ctfforge", "--help", NULL};
    assert(ctfforge_cli(2, b1) == 0);
    char *b2[] = {"ctfforge", "--version", NULL};
    assert(ctfforge_cli(2, b2) == 0);
    char *b3[] = {"ctfforge", "list", NULL};
    assert(ctfforge_cli(2, b3) == 0);
    char *b4[] = {"ctfforge", "list", "-c", "web", NULL};
    assert(ctfforge_cli(4, b4) == 1);
    char *b5[] = {"ctfforge", "foo", NULL};
    assert(ctfforge_cli(2, b5) == 1);

    db_close();
    sqlite3_shutdown();
    printf("Test cli... PASSED\n");
    return 0;
}
