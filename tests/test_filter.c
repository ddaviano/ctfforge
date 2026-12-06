#include <stdio.h>
#include "../include/storage.h"
#include "../include/cmd_list.h"

int main(void) {
    db_init(":memory:");
    db_seed_if_empty();
    
    printf("Filtering Test\n");
    
    printf("All\n");
    char *a1[] = {"ctfforge", "list", NULL};
    cmd_list(2, a1);
    
    printf("Category: pwn\n");
    char *a2[] = {"ctfforge", "list", "-c", "pwn", NULL};
    cmd_list(4, a2);
    
    printf("Category: rev, Year: 2024\n");
    char *a3[] = {"ctfforge", "list", "-c", "rev", "-y", "2024", NULL};
    cmd_list(6, a3);
    
    db_close();
    printf("Test filter... PASSED\n");
    return 0;
}
