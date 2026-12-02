#include "ctfforge.h"
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_help(void) {
    puts("CTFForge - Local CTF Challenge Manager");
    puts("Usage : ");
    puts("  ctfforge [command]");
    puts("Commands:");
    puts("  list       list challenges");
    puts("  --help     Show Help");
    puts("  --version  Show Version");
}

static int is_valid_number(const char *str) {
    if (str == NULL || *str == '\0')
        return 0;
    for (size_t i = 0; str[i] != '\0'; i++) {
        if (!isdigit((unsigned char)str[i]))
            return 0;
    }
    return 1;
}

static int list(int argc, char *argv[]) {
    char *category = NULL;
    int year = -1;
    int opt;
    char *endptr;
    long value;
    optind = 2;
    opterr = 0;

    static struct option options[] = {
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}};

    while ((opt = getopt_long(argc, argv, "c:y:h", options, NULL)) != -1) {
        switch (opt) {
        case 'c':
            if (strcmp(optarg, "pwn") != 0 && strcmp(optarg, "rev") != 0) {
                fprintf(stderr, "Error: Kategori harus pwn atau rev\n");
                return 1;
            }
            category = optarg;
            break;
        case 'y':
            if (!is_valid_number(optarg)) {
                fprintf(stderr, "Error: Tahun harus berupa angka.\n");
                return 1;
            }
            errno = 0;
            value = strtol(optarg, &endptr, 10);

            if (errno == ERANGE || endptr == optarg || *endptr != '\0') {
                fprintf(stderr, "Error: konversi tahun gagal\n");
                return 1;
            }

            if (value < 2000 || value > 2100) {
                fprintf(stderr,
                        "Error: Rentang tahun harus diantara 2000-2100\n");
                return 1;
            }
            year = (int)value;
            break;
        case 'h':
            print_help();
            return 0;
        case '?':
            fprintf(stderr, "Error: Option tidak dikenali\n");
            return 1;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Error: Argumen tidak dikenal '%s'\n", argv[optind]);
        return 1;
    }

    if (year == -1) {
        printf("Menjalankan list -> Kategori: %s, Tahun: semua\n",
               category ? category : "semua");
    } else {
        printf("Menjalankan list -> Kategori: %s, Tahun: %d\n",
               category ? category : "semua", year);
    }

    return 0;
}

int ctfforge_cli(int argc, char *argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    }

    if (strcmp(argv[1], "--help") == 0) {
        print_help();
        return 0;
    }

    if (strcmp(argv[1], "--version") == 0) {
        puts("CTFForge v0.1.0");
        return 0;
    }

    if (strcmp(argv[1], "list") == 0) {
        return list(argc, argv);
    }

    fprintf(stderr, "Unknown Command: %s\n", argv[1]);

    return 1;
}
