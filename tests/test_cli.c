#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../include/ctfforge.h"
#include "../include/storage.h"
#include "../include/cmd_list.h"  
#include "../include/cmd_show.h"
#include "../include/cmd_add.h"

int main(void) {
    db_init(":memory:");
    db_seed_if_empty();

    char *a1[] = {"ctfforge", "list", NULL};
    assert(cmd_list(2, a1) == 0);
    
    char *a2[] = {"ctfforge", "list", "-c", "pwn", NULL};
    assert(cmd_list(4, a2) == 0);
    
    char *a3[] = {"ctfforge", "list", "-c", "rev", "-y", "2024", NULL};
    assert(cmd_list(6, a3) == 0);
    
    char *a4[] = {"ctfforge", "list", "buffer", NULL};
    assert(cmd_list(3, a4) == 0);
    
    char *a5[] = {"ctfforge", "list", "-c", "pwn", "stack", NULL};
    assert(cmd_list(5, a5) == 0);
    
    // Error paths
    char *a6[] = {"ctfforge", "list", "-c", "web", NULL};
    assert(cmd_list(4, a6) == 1);
    
    char *a7[] = {"ctfforge", "list", "-y", "1999", NULL};
    assert(cmd_list(4, a7) == 1);
    
    char *a8[] = {"ctfforge", "list", "-y", "abc", NULL};
    assert(cmd_list(4, a8) == 1);
    
    char *a9[] = {"ctfforge", "list", "--unknown", NULL};
    assert(cmd_list(3, a9) == 1);

    char *c1[] = {"ctfforge", "add", "-n", "Test Chal", "-e", "Test Ev", "-c", "pwn", "-y", "2023", "-p", "path/test"};
    assert(cmd_add(12, c1) == 0);

    char *c2[] = {"ctfforge", "show", "1"};
    assert(cmd_show(3, c2) == 0);
    
    db_close();
    printf("Test cli... PASSED\n");
    return 0;
}
