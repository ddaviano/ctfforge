#include "../include/ctfforge.h"
#include "../include/storage.h"
#include "../include/ingest.h"
#include <sys/stat.h>
#include <sys/types.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define COLOR_PWN "\033[31m"
#define COLOR_REV   "\033[33m" 
#define COLOR_RESET "\033[0m"  // normal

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

static void print_challenges(const char *category, int year, const char *keywords) {
    Challenge *challenges = NULL;
    int count = db_get_all(&challenges);

    int found = 0;

    for (int i = 0;i < count;i++) {
        if (category != NULL) {
            if (strcmp(category, "pwn") == 0 && challenges[i].category != CATEGORY_PWN) continue;
            if (strcmp(category, "rev") == 0 && challenges[i].category != CATEGORY_REV) continue;
        }
        if (year != -1 && challenges[i].year != (unsigned char)year) continue;
        if (keywords != NULL && keywords[0] != '\0' && !contains_ci(challenges[i].name, keywords)) continue;

        found = 1;
        printf("[%u] %-20s (", challenges[i].id, challenges[i].name);
        switch(challenges[i].category) {
            case CATEGORY_PWN: printf(COLOR_PWN "pwn" COLOR_RESET); break;
            case CATEGORY_REV: printf(COLOR_REV "rev" COLOR_RESET); break;
            default:           printf("Unknown\n"); break;
        }
        printf(", %u) @ %s\n", challenges[i].year, challenges[i].event);
    }
    
    if (!found) puts("Tidak ada tantangan yang cocok\n");

    db_free_all(challenges, count);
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

    print_challenges(category, year, keywords);

    free(keywords);

    return 0;
}

static int cmd_show(int argc, char *argv[]) {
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


static int cmd_add(int argc, char *argv[]) {
    char *name = NULL, *event = NULL, *path = NULL;
    int category = 0, year = 0;
    int opt;

    optind = 2;
    opterr = 0;

    static const struct option options[] = {
        {"name", required_argument, NULL, 'n'},
        {"event", required_argument, NULL, 'e'},
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {"path", required_argument, NULL, 'p'},
        {NULL, 0, NULL, 0}
    };

    while ((opt = getopt_long(argc, argv, "n:e:c:y:p:", options, NULL)) != -1) {
        switch (opt) {
            case 'n': name = optarg; break;
            case 'e': event = optarg; break;
            case 'p': path = optarg; break;
            case 'c':
                if (strcmp(optarg, "pwn") == 0) category = CATEGORY_PWN;
                else if (strcmp(optarg, "rev") == 0) category = CATEGORY_REV;
                else { fprintf(stderr, "Error: kategori harus pwn/rev\n"); return 1; }
                break;
            case 'y':
                if (!is_valid_number(optarg)) { fprintf(stderr, "Error: tahun harus angka\n"); return 1; }
                year = atoi(optarg);
                break;
            case '?':
                fprintf(stderr, "Error: Opsi tidak dikenali\n");
                return 1;
        }
    }

    if (!name || !event || !path || category == 0 || year == 0) {
        fprintf(stderr, "Error: Field --name, --event, --category, --year, --path wajib diisi.\n");
        return 1;
    }

    if (db_insert(name, event, category, year, path)) {
        printf("[OK] Challenge '%s' berhasil ditambahkan!\n", name);
        return 0;
    } else {
        fprintf(stderr, "[x] Gagal menambahkan challenge ke database.\n");
        return 1;
    }
}

static int cmd_import(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: ctfforge import <url>\n");
        return 1;
    }

    const char *url = argv[2];
    char filename[256] = {0};
    char filepath[512] = {0};

    get_filename_from_url(url, filename, sizeof(filename));

    system("mkdir -p challenges");

    snprintf(filepath, sizeof(filepath), "challenges/%s", filename);

    printf("Mengundah dari %s...\n", url);

    if (!download_file(url, filepath)) {
        fprintf(stderr, "[x] Gagal mengunduh file dari URL\n");
        return 1;
    }

    printf("[DONE] File disimpan di: %s\n", filepath);

    if (strstr(filename, ".zip") || strstr(filename, ".tar") || strstr(filename, ".gz")) {
        char extract_dir[512];
        snprintf(extract_dir, sizeof(extract_dir), "challenges/%.*s", (int)(strlen(filename) - 4), filename);

        mkdir(extract_dir, 0777);

        printf("[INFO] Mengekstrak %s ke %s...\n", filename, extract_dir);

        if (extract_archive(filepath, extract_dir)) {
            printf("[DONE] Ekstrak berhasil!\n");
            remove(filepath);
            snprintf(filepath, sizeof(filepath), "%s", extract_dir);

            char *dot = strrchr(filename, '.');
            if (dot) *dot = '\0';

        } else {
            fprintf(stderr, "[FAIL] Gagal Mengekstrak archive.\n");
            return 1;
        }
    }

    if (db_insert(filename, "Imported Challenge", CATEGORY_PWN, 2025, filepath)) {
        printf("[DONE] Challenge berhasil ditambahkan ke database\n");
        return 0;
    } else {
        fprintf(stderr, "[WARN] File sudah ada di database\n");
        return 1;
    }
}

int ctfforge_cli(int argc, char *argv[]) {
    if (!db_init("ctfforge.db")) return 1;
    db_seed_if_empty();
    int rc = 0;

    if (argc < 2) print_help();
    else if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_help();
    } else if (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--version") == 0) {
        puts("CTFForge v0.4.0");
    } else if (strcmp(argv[1], "list") == 0) {
        rc = list(argc, argv);
    } else if (strcmp(argv[1], "show") == 0) {
        rc = cmd_show(argc, argv);
    } else if (strcmp(argv[1], "add") == 0) {
        rc = cmd_add(argc, argv);
    } else if (strcmp(argv[1], "import") == 0) {
        rc = cmd_import(argc, argv);
    } else { 
        fprintf(stderr, "Unknown Command: %s\n", argv[1]); 
        rc = 1;
    }

    db_close();
    return rc;
}
