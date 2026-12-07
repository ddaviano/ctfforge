#include "../../include/cmd_stats.h"
#include "../../include/ctfforge.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <stdio.h>
#include <string.h>

#define CATEGORY_COUNT (CATEGORY_OSINT + 1)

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
        ui_err("Gagal membaca database.");
        return 1;
    }

    int todo = 0, wip = 0, solved = 0;
    int cat_total[CATEGORY_COUNT] = {0};
    int cat_solved[CATEGORY_COUNT] = {0};
    int with_flag = 0;

    for (int i = 0; i < count; i++) {
        ChallengeStatus st = chals[i].status;
        if (st == STATUS_SOLVED) {
            solved++;
        } else if (st == STATUS_IN_PROGRESS) {
            wip++;
        } else {
            todo++;
        }

        ChallengeCategory cat = chals[i].category;
        if (cat > CATEGORY_UNKNOWN && cat < CATEGORY_COUNT) {
            cat_total[cat]++;
            if (st == STATUS_SOLVED) {
                cat_solved[cat]++;
            }
        }

        if (chals[i].flag && chals[i].flag[0] != '\0') {
            with_flag++;
        }
    }

    static const ChallengeCategory ordered_cats[] = {
        CATEGORY_PWN,       CATEGORY_REV,  CATEGORY_WEB,  CATEGORY_CRYPTO,
        CATEGORY_FORENSICS, CATEGORY_MISC, CATEGORY_OSINT};
    const size_t num_cats = sizeof(ordered_cats) / sizeof(ordered_cats[0]);

    if (json_mode) {
        printf("{\"total\":%d,\"solved\":%d,\"wip\":%d,\"todo\":%d,"
               "\"with_flag\":%d",
               count, solved, wip, todo, with_flag);
        for (size_t i = 0; i < num_cats; i++) {
            ChallengeCategory c = ordered_cats[i];
            printf(",\"%s\":{\"total\":%d,\"solved\":%d}",
                   category_to_str(c), cat_total[c], cat_solved[c]);
        }
        puts("}");
    } else if (ui_use_color()) {
        char meta[64];
        snprintf(meta, sizeof(meta), "%d/%d solved (%d flags)", solved, count,
                 with_flag);
        ui_header("ctfforge stats", meta);

        printf("  ");
        ui_progress_bar(solved, count, 28);
        int pct = (count > 0) ? ((solved * 100) / count) : 0;
        printf("  \033[1m%d%%\033[0m\n\n", pct);

        char s_buf[32], w_buf[32], t_buf[32];
        snprintf(s_buf, sizeof(s_buf), "%d", solved);
        snprintf(w_buf, sizeof(w_buf), "%d", wip);
        snprintf(t_buf, sizeof(t_buf), "%d", todo);

        ui_kv("Solved", s_buf, 1);
        ui_kv("WIP", w_buf, 2);
        ui_kv("Todo", t_buf, 5);
        ui_section("By Category");

        for (size_t i = 0; i < num_cats; i++) {
            ChallengeCategory c = ordered_cats[i];
            if (c != CATEGORY_PWN && c != CATEGORY_REV && cat_total[c] == 0) {
                continue;
            }
            char c_buf[32];
            snprintf(c_buf, sizeof(c_buf), "%d / %d", cat_solved[c],
                     cat_total[c]);
            ui_kv(category_to_str(c), c_buf, (c == CATEGORY_PWN) ? 4 : 0);
        }
        putchar('\n');
    } else {
        puts("CTFForge Progress");
        puts("-----------------");
        printf("Total   : %d\n", count);
        printf("Solved  : %d (flags: %d)\n", solved, with_flag);
        printf("WIP     : %d\n", wip);
        printf("Todo    : %d\n", todo);
        for (size_t i = 0; i < num_cats; i++) {
            ChallengeCategory c = ordered_cats[i];
            if (c != CATEGORY_PWN && c != CATEGORY_REV && cat_total[c] == 0) {
                continue;
            }
            printf("%-9s: %d/%d solved\n", category_to_str(c), cat_solved[c],
                   cat_total[c]);
        }
    }

    db_free_all(chals, count);
    return 0;
}
