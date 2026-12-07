#include "../../include/cmd_stats.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <stdio.h>
#include <string.h>

int cmd_stats(int argc, char *argv[]) {
    int json_mode = 0;
    if (argc > 2) {
        if (argc == 3 && strcmp(argv[2], "--json") == 0) {
            json_mode = 1;
        } else {
            fprintf(stderr, "Usage: ctfforge stats [--json]\n");
            return 1;
        }
    }

    Challenge *chals = NULL;
    int count = db_get_all(&chals);
    if (count < 0) {
        fprintf(stderr, "Error: Gagal membaca database.\n");
        return 1;
    }

    int todo = 0, wip = 0, solved = 0;
    int pwn_total = 0, pwn_solved = 0;
    int rev_total = 0, rev_solved = 0;
    int with_flag = 0;

    for (int i = 0; i < count; i++) {
        if (chals[i].status == STATUS_SOLVED) {
            solved++;
        } else if (chals[i].status == STATUS_IN_PROGRESS) {
            wip++;
        } else {
            todo++;
        }

        if (chals[i].category == CATEGORY_PWN) {
            pwn_total++;
            if (chals[i].status == STATUS_SOLVED) {
                pwn_solved++;
            }
        } else if (chals[i].category == CATEGORY_REV) {
            rev_total++;
            if (chals[i].status == STATUS_SOLVED) {
                rev_solved++;
            }
        }

        if (chals[i].flag && chals[i].flag[0] != '\0') {
            with_flag++;
        }
    }

    if (json_mode) {
        printf("{\"total\":%d,\"solved\":%d,\"wip\":%d,\"todo\":%d,"
               "\"with_flag\":%d,\"pwn\":{\"total\":%d,\"solved\":%d},"
               "\"rev\":{\"total\":%d,\"solved\":%d}}\n",
               count, solved, wip, todo, with_flag, pwn_total, pwn_solved,
               rev_total, rev_solved);
    } else {
        puts("CTFForge Progress");
        puts("-----------------");
        printf("Total   : %d\n", count);
        printf("Solved  : %d (flags: %d)\n", solved, with_flag);
        printf("WIP     : %d\n", wip);
        printf("Todo    : %d\n", todo);
        printf("Pwn     : %d/%d solved\n", pwn_solved, pwn_total);
        printf("Rev     : %d/%d solved\n", rev_solved, rev_total);
    }

    db_free_all(chals, count);
    return 0;
}
