#include "../../include/cmd_show.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COLOR_PWN   "\033[31m"
#define COLOR_REV   "\033[33m"
#define COLOR_RESET "\033[0m"

int cmd_show(int argc, char *argv[]) {
    if (argc < 3 || !is_valid_number(argv[2])) {
        fprintf(stderr, "Usage: ctfforge show <id>\n");
        return 1;
    }

    int target_id = atoi(argv[2]);
    Challenge *challenges = NULL;
    int count = db_get_all(&challenges);
    int found = 0;

    for (int i = 0;i < count;i++) {
        if (challenges[i].id == (unsigned int)target_id) {
            found = 1;
            printf("ID       : %u\n", challenges[i].id);
            printf("Name     : %s\n", challenges[i].name);
            printf("Event    : %s\n", challenges[i].event);
            printf("Category : ");
            switch(challenges[i].category) {
                case CATEGORY_PWN: printf(COLOR_PWN "pwn" COLOR_RESET "\n"); break;
                case CATEGORY_REV: printf(COLOR_REV "rev" COLOR_RESET "\n"); break;
                default: printf("Unknown\n"); break;
            }
            printf("Year     : %u\n", challenges[i].year);
            printf("Path     : %s\n", challenges[i].path);
            break;
        }
    }

    if (!found) printf("Challenge dengan ID %d tidak ditemukan.\n", target_id);
    db_free_all(challenges, count);
    return 0;    
}
