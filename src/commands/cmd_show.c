#include "../../include/cmd_show.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COLOR_PWN   "\033[31m"
#define COLOR_REV   "\033[33m"
#define COLOR_RESET "\033[0m"

static void print_safe(const char *str) {
    if (!str) return;
    for (int i = 0; str[i] != '\0'; i++) {
        if (str[i] >= 32 && str[i] <= 126) {
            putchar(str[i]);
        }
    }
}

int cmd_show(int argc, char *argv[]) {
    if (argc < 3 || !is_valid_number(argv[2])) {
        fprintf(stderr, "Usage: ctfforge show <id>\n");
        return 1;
    }

    char *endptr;
    errno = 0;
    long val = strtol(argv[2], &endptr, 10);
    
    if (errno == ERANGE || *endptr != '\0' || val > 2147483647 || val < 0) {
        fprintf(stderr, "Error: ID tidak valid atau di luar batas.\n");
        return 1;
    }
    
    int target_id = (int)val;

    Challenge *challenges = NULL;
    int count = db_get_all(&challenges);
    int found = 0;

    for (int i = 0; i < count; i++) {
        if (challenges[i].id == (unsigned int)target_id) {
            found = 1;
            printf("ID       : %u\n", challenges[i].id);
            
            printf("Name     : ");
            print_safe(challenges[i].name);
            putchar('\n');
            
            printf("Event    : ");
            print_safe(challenges[i].event);
            putchar('\n');
            
            printf("Category : ");
            switch(challenges[i].category) {
                case CATEGORY_PWN: printf(COLOR_PWN "pwn" COLOR_RESET "\n"); break;
                case CATEGORY_REV: printf(COLOR_REV "rev" COLOR_RESET "\n"); break;
                default: printf("Unknown\n"); break;
            }
            
            printf("Year     : %u\n", challenges[i].year);
            
            printf("Path     : ");
            print_safe(challenges[i].path);
            putchar('\n');
            
            break;
        }
    }

    if (!found) {
        fprintf(stderr, "Challenge dengan ID %d tidak ditemukan.\n", target_id);
    }
    
    db_free_all(challenges, count);
    
    return found ? 0 : 1;    
}
