#include "../../include/cmd_list.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COLOR_PWN "\033[31m"
#define COLOR_REV "\033[33m"
#define COLOR_RESET "\033[0m"

static void print_safe(const char *str) {
    if (!str)
        return;
    for (int i = 0; str[i] != '\0'; i++) {
        if (str[i] >= 32 && str[i] <= 126) {
            putchar(str[i]);
        }
    }
}

void print_challenges(const char *category, int year, const char *keywords) {
    Challenge *challenges = NULL;
    int count = db_get_all(&challenges);

    int found = 0;

    for (int i = 0; i < count; i++) {
        if (category != NULL) {
            if (strcmp(category, "pwn") == 0 &&
                challenges[i].category != CATEGORY_PWN)
                continue;
            if (strcmp(category, "rev") == 0 &&
                challenges[i].category != CATEGORY_REV)
                continue;
        }
        if (year != -1 && challenges[i].year != (unsigned int)year)
            continue;
        if (keywords != NULL && keywords[0] != '\0' &&
            !contains_ci(challenges[i].name, keywords))
            continue;

        found = 1;

        printf("[%u] ", challenges[i].id);
        print_safe(challenges[i].name);

        int name_len = strlen(challenges[i].name);
        int padding = (name_len < 20) ? (20 - name_len) : 1;
        for (int p = 0; p < padding; p++)
            putchar(' ');

        printf(" (");
        switch (challenges[i].category) {
        case CATEGORY_PWN:
            printf(COLOR_PWN "pwn" COLOR_RESET);
            break;
        case CATEGORY_REV:
            printf(COLOR_REV "rev" COLOR_RESET);
            break;
        default:
            printf("Unknown");
            break;
        }

        printf(", %u) @ ", challenges[i].year);
        print_safe(challenges[i].event);
        putchar('\n');
    }

    if (!found)
        puts("Tidak ada tantangan yang cocok");

    db_free_all(challenges, count);
}

int cmd_list(int argc, char *argv[]) {
    char *keywords = NULL;
    char *category = NULL;
    int year = -1;
    char *endptr;
    long value;
    optind = 2;
    opterr = 0;
    int opt;

    static const struct option options[] = {
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0} // sentinel: akhir array
    };

    while ((opt = getopt_long(argc, argv, "c:y:h", options, NULL)) != -1) {
        switch (opt) {
        case 'c':
            if (strcmp(optarg, "rev") != 0 && strcmp(optarg, "pwn") != 0) {
                fprintf(stderr,
                        "Error: invalid category '%s' (allowed: rev, pwn)\n",
                        optarg);
                return 1;
            }
            category = optarg;
            break;
        case 'y':
            if (!is_valid_number(optarg)) {
                fprintf(stderr, "Error: not number\n");
                return 1;
            }

            errno = 0;
            value = strtol(optarg, &endptr, 10);

            if (errno == ERANGE || endptr == optarg || *endptr != '\0') {
                fprintf(stderr, "Error: invalid number '%s'\n", optarg);
                return 1;
            }

            if (value < 2000 || value > 2100) {
                fprintf(stderr,
                        "Error: invalid year '%ld' (must be between 2000 and "
                        "2100)\n",
                        value);
                return 1;
            }

            year = (int)value;
            break;
        case 'h':
            print_help();
            return 0;
        case '?':
            fprintf(stderr, "Try '%s --help' for more information.\n", argv[0]);
            return 1;
        }
    }

    if (optind < argc) {
        keywords = join_keywords(argv + optind, argc - optind);
        if (keywords == NULL) {
            return 1;
        }
        printf("Search : %s\n", keywords);
    }

    print_challenges(category, year, keywords);

    free(keywords);

    return 0;
}
