#include "../../include/cmd_list.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t safe_display_len(const char *str) {
    if (!str) {
        return 0;
    }
    size_t len = 0;
    for (size_t i = 0; str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c >= 32 && c <= 126) {
            len++;
        }
    }
    return len;
}

static int matches_filters(const Challenge *c, int has_cat,
                           ChallengeCategory cat, int year, int has_status,
                           ChallengeStatus status, const char *event_kw,
                           const char *elf_kw, const char *keywords) {
    if (has_cat && c->category != cat) {
        return 0;
    }
    if (year != -1 && c->year != (unsigned int)year) {
        return 0;
    }
    if (has_status && c->status != status) {
        return 0;
    }
    if (event_kw && event_kw[0] != '\0' && !contains_ci(c->event, event_kw)) {
        return 0;
    }
    if (elf_kw && elf_kw[0] != '\0' && !contains_ci(c->elf_summary, elf_kw)) {
        return 0;
    }
    if (keywords && keywords[0] != '\0' && !contains_ci(c->name, keywords)) {
        return 0;
    }
    return 1;
}

static void print_plain_status(ChallengeStatus st) {
    switch (st) {
    case STATUS_SOLVED:
        printf("[solved]");
        break;
    case STATUS_IN_PROGRESS:
        printf("[wip]   ");
        break;
    case STATUS_TODO:
    default:
        printf("[todo]  ");
        break;
    }
}

static int print_challenges(int has_cat, ChallengeCategory cat, int year,
                            int has_status, ChallengeStatus status,
                            const char *event_kw, const char *elf_kw,
                            const char *keywords, int json_mode) {
    Challenge *challenges = NULL;
    int count = db_get_all(&challenges);
    if (count < 0) {
        ui_err("Gagal membaca database.");
        return 1;
    }

    int color = ui_use_color();
    int found = 0;
    int shown = 0, solved_cnt = 0, wip_cnt = 0, todo_cnt = 0;

    if (json_mode) {
        putchar('[');
    } else if (color && count > 0) {
        ui_header("ctfforge", "challenges");
    }

    for (int i = 0; i < count; i++) {
        if (!matches_filters(&challenges[i], has_cat, cat, year, has_status,
                             status, event_kw, elf_kw, keywords)) {
            continue;
        }

        if (json_mode) {
            if (found) {
                putchar(',');
            }
            fprint_challenge_json(stdout, &challenges[i]);
            found = 1;
            continue;
        }

        found = 1;
        shown++;
        if (challenges[i].status == STATUS_SOLVED) {
            solved_cnt++;
        } else if (challenges[i].status == STATUS_IN_PROGRESS) {
            wip_cnt++;
        } else {
            todo_cnt++;
        }

        if (color) {
            printf("  \033[38;2;247;168;184m#%-3u\033[0m ", challenges[i].id);
            ui_status_pill(challenges[i].status);
            printf("  ");
            print_safe(challenges[i].name);

            size_t name_len = safe_display_len(challenges[i].name);
            size_t padding = (name_len < 22) ? (22 - name_len) : 1;
            for (size_t p = 0; p < padding; p++) {
                putchar(' ');
            }
            putchar(' ');
            ui_category_text(challenges[i].category);
            printf("   ");
            print_safe(challenges[i].event);

            size_t ev_len = safe_display_len(challenges[i].event);
            size_t ev_pad = (ev_len < 16) ? (16 - ev_len) : 1;
            for (size_t p = 0; p < ev_pad; p++) {
                putchar(' ');
            }
            printf(" \033[2m%u\033[0m\n", challenges[i].year);
        } else {
            printf("[%u] ", challenges[i].id);
            print_plain_status(challenges[i].status);
            putchar(' ');
            print_safe(challenges[i].name);

            size_t name_len = safe_display_len(challenges[i].name);
            size_t padding = (name_len < 20) ? (20 - name_len) : 1;
            for (size_t p = 0; p < padding; p++) {
                putchar(' ');
            }

            printf(" (%s, %u) @ ", category_to_str(challenges[i].category),
                   challenges[i].year);
            print_safe(challenges[i].event);
            putchar('\n');
        }
    }

    if (json_mode) {
        puts("]");
    } else if (!found) {
        puts("Tidak ada tantangan yang cocok");
    } else {
        if (color) {
            printf("\n  ");
            ui_progress_bar(solved_cnt, shown, 16);
            printf("  \033[2m%d total · %d solved · %d wip · %d todo\033[0m\n\n",
                   shown, solved_cnt, wip_cnt, todo_cnt);
        } else {
            printf("Total: %d (solved: %d, wip: %d, todo: %d)\n", shown,
                   solved_cnt, wip_cnt, todo_cnt);
        }
    }

    db_free_all(challenges, count);
    return 0;
}

int cmd_list(int argc, char *argv[]) {
    char *keywords = NULL;
    const char *event_kw = NULL;
    const char *elf_kw = NULL;
    int has_cat = 0;
    ChallengeCategory cat = CATEGORY_UNKNOWN;
    int has_status = 0;
    ChallengeStatus status = STATUS_TODO;
    int year = -1;
    int json_mode = 0;
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;
    int opt;

    static const struct option options[] = {
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {"status", required_argument, NULL, 's'},
        {"event", required_argument, NULL, 'e'},
        {"elf", required_argument, NULL, 'x'},
        {"json", no_argument, NULL, 1000},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}};

    while ((opt = getopt_long(sub_argc, sub_argv, "c:y:s:e:x:h", options,
                              NULL)) != -1) {
        switch (opt) {
        case 'c':
            if (!parse_category(optarg, &cat)) {
                fprintf(stderr,
                        "Error: invalid category '%s' (allowed: rev, pwn, web, crypto, forensics, misc, osint)\n",
                        optarg);
                return 1;
            }
            has_cat = 1;
            break;
        case 'y':
            if (!parse_year_str(optarg, &year)) {
                fprintf(stderr,
                        "Error: invalid year '%s' (must be between 2000 and "
                        "2100)\n",
                        optarg);
                return 1;
            }
            break;
        case 's':
            if (!parse_status(optarg, &status)) {
                fprintf(stderr,
                        "Error: invalid status '%s' (allowed: todo, wip, "
                        "solved)\n",
                        optarg);
                return 1;
            }
            has_status = 1;
            break;
        case 'e':
            event_kw = optarg;
            break;
        case 'x':
            elf_kw = optarg;
            break;
        case 1000:
            json_mode = 1;
            break;
        case 'h':
            print_help();
            return 0;
        case '?':
            fprintf(stderr, "Try '%s --help' for more information.\n", argv[0]);
            return 1;
        }
    }

    if (optind < sub_argc) {
        keywords = join_keywords(sub_argv + optind, sub_argc - optind);
        if (keywords == NULL) {
            return 1;
        }
        if (!json_mode) {
            printf("Search : ");
            print_safe(keywords);
            putchar('\n');
        }
    }

    int rc = print_challenges(has_cat, cat, year, has_status, status, event_kw,
                              elf_kw, keywords, json_mode);

    free(keywords);

    return rc;
}
