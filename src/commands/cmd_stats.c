#include "../../include/cmd_stats.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include "../../include/ui.h"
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

    } else if (ui_use_color()) {
        char meta[64];
        snprintf(meta, sizeof(meta), "%d/%d solved (%d flags)", solved, count,
                 with_flag);
        ui_header("ctfforge stats", meta);

        printf("  ");
        ui_progress_bar(solved, count, 28);
        int pct = (count > 0) ? ((solved * 100) / count) : 0;
        printf("  \033[1m%d%%\033[0m\n\n", pct);

        char s_buf[32], w_buf[32], t_buf[32], p_buf[32], r_buf[32];
        snprintf(s_buf, sizeof(s_buf), "%d", solved);
        snprintf(w_buf, sizeof(w_buf), "%d", wip);
        snprintf(t_buf, sizeof(t_buf), "%d", todo);
        snprintf(p_buf, sizeof(p_buf), "%d / %d", pwn_solved, pwn_total);
        snprintf(r_buf, sizeof(r_buf), "%d / %d", rev_solved, rev_total);

        ui_kv("Solved", s_buf, 1);
        ui_kv("WIP", w_buf, 2);
        ui_kv("Todo", t_buf, 5);
        ui_section("By Category");
        ui_kv("pwn", p_buf, 4);
        ui_kv("rev", r_buf, 0);
        putchar('\n');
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
