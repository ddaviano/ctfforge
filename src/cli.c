#include "../include/ctfforge.h"
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static Challenge challenges[] = {
    {.id = 1,
     .name = "Buffer Overflow 1",
     .event = "picoCTF",
     .category = CATEGORY_PWN,
     .year = 2025,
     .path = "picoCTF/buffer-overflow-1"},
    {.id = 2,
     .name = "Simple XOR",
     .event = "CTF Example",
     .category = CATEGORY_REV,
     .year = 2024,
     .path = "example/simple-xor"},
    {.id = 3,
     .name = "Stack Smash",
     .event = "CTF Example",
     .category = CATEGORY_PWN,
     .year = 2025,
     .path = "example/stack-smash"},
};

static int is_valid_number(const char *str) {
    if (str == NULL || *str == '\0') {
        return 0;
    }

    for (size_t i = 0; str[i] != '\0'; i++) {
        if (!isdigit((unsigned char)str[i])) {
            return 0;
        }
    }

    return 1;
}

static char *allocate_buffer(size_t size) {
    char *buffer = malloc(size);

    if (buffer == NULL) {
        fprintf(stderr, "Error: alokasi memori gagal\n");
        return NULL;
    }

    return buffer;
}

size_t calculate_buffer_size(char *keywords[], int count) {
    if (keywords == NULL) {
        return 0;
    }

    if (count <= 0) {
        return 0;
    }

    size_t total = 0;

    for (int i = 0; i < count; i++) {
        if (keywords[i] == NULL) {
            return 0;
        }

        total += strlen(keywords[i]);
    }

    total += (count - 1);
    total += 1;
    return total;
}

char *join_keywords(char *keywords[], int count) {
    if (keywords == NULL) {
        fprintf(stderr, "Error: keywords is NULL\n");
        return NULL;
    }

    if (count <= 0) {
        fprintf(stderr, "Error: count must be > 0\n");
        return NULL;
    }

    size_t size = calculate_buffer_size(keywords, count);

    if (size == 0) {
        fprintf(stderr, "Error: Invalid keywords (NULL Element)\n");
        return NULL;
    }

    char *buffer = allocate_buffer(size);

    if (buffer == NULL) {
        return NULL;
    }

    buffer[0] = '\0';

    for (int i = 0; i < count; i++) {
        if (i > 0) {
            strcat(buffer, " ");
        }
        strcat(buffer, keywords[i]);
    }

    return buffer;
}

static void print_help(void) {
    puts("CTFForge - Local CTF Challenge Manager");
    puts("");
    puts("Usage:");
    puts("  ctfforge <command> [options]");
    puts("");
    puts("Commands:");
    puts("  list                       List challenges");
    puts("  --help, -h                 Show this help");
    puts("  --version, -v              Show version");
    puts("");
    puts("List options:");
    puts("  -c, --category <pwn|rev>   Filter by category");
    puts("  -y, --year <YYYY>          Filter by year (2000-2100)");
    puts("  <keyword...>               Search by name");
    puts("Examples:");
    puts("  ctfforge list");
    puts("  ctfforge list -c pwn");
    puts("  ctfforge list -c pwn -y 2025");
    puts("  ctfforge list buffer");
}

static int contains_ci(const char *heystack, const char *needle) {
    if (needle == NULL || *needle == '\0') {
        return 1;
    }

    if (heystack == NULL) {
        return 0;
    }

    size_t nlen = strlen(needle);

    for (size_t i = 0; heystack[i] != '\0'; i++) {
        size_t j = 0;
        while (j < nlen && heystack[i + j] != '\0' &&
               tolower((unsigned char)heystack[i + j]) ==
                   tolower((unsigned char)needle[j])) {
            j++;
        }

        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

static void print_challenges(const char *category, int year,
                             const char *keywords) {
    size_t count = sizeof(challenges) / sizeof(challenges[0]);
    int found = 0;

    for (size_t i = 0; i < count; i++) {

        if (keywords != NULL && keywords[0] != '\0') {
            if (!contains_ci(challenges[i].name, keywords)) {
                continue;
            }
        }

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

        found = 1;

        printf("ID       : %u\n", challenges[i].id);
        printf("Name     : %s\n", challenges[i].name);
        printf("Event    : %s\n", challenges[i].event);
        printf("Category : ");
        switch (challenges[i].category) {
        case CATEGORY_PWN:
            puts("pwn");
            break;
        case CATEGORY_REV:
            puts("rev");
            break;
        case CATEGORY_UNKNOWN:
            puts("unknown");
            break;
        }

        printf("Year     : %u\n", challenges[i].year);
        printf("Path     : %s\n", challenges[i].path);
    }

    if (!found)
        puts("Tidak ada tantangan yang cocok\n");
}

static int list(int argc, char *argv[]) {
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
                        "Error: invalid year '%lu' (must be between 2000 and "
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

    printf("Kategori: %s", category ? category : "semua");
    if (year == -1)
        printf(", Tahun: semua\n");
    else
        printf(", Tahun: %d\n", year);

    print_challenges(category, year, keywords);

    free(keywords);

    return 0;
}

int ctfforge_cli(int argc, char *argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    }

    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_help();
        return 0;
    }

    if (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--version") == 0) {
        puts("CTFForge v0.1.0");
        return 0;
    }

    if (strcmp(argv[1], "list") == 0) {
        return list(argc, argv);
    }

    fprintf(stderr, "Unknown Command: %s\n", argv[1]);

    return 1;
}
