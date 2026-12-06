#include "../../include/ctfforge.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_safe(const char *str) {
    if (!str) return;
    for (int i = 0; str[i] != '\0'; i++) {
        if (str[i] >= 32 && str[i] <= 126) {
            putchar(str[i]);
        }
    }
}

int cmd_add(int argc, char *argv[]) {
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
            else {
                fprintf(stderr, "Error: kategori harus pwn/rev\n");
                return 1;
            }
            break;
        case 'y': {
            char *endptr;
            errno = 0;
            long val = strtol(optarg, &endptr, 10);
            if (errno == ERANGE || *endptr != '\0' || val < 2000 || val > 2100) {
                fprintf(stderr, "Error: tahun harus angka antara 2000-2100\n");
                return 1;
            }
            year = (int)val;
            break;
        }
        case '?':
            fprintf(stderr, "Error: Opsi tidak dikenali\n");
            return 1;
        }
    }

    if (!name || !event || !path || category == 0 || year == 0) {
        fprintf(stderr, "Error: Field --name, --event, --category, --year, --path wajib diisi.\n");
        return 1;
    }

    if (strstr(path, "..") != NULL) {
        fprintf(stderr, "Error: Path tidak boleh mengandung '..' (Path Traversal)\n");
        return 1;
    }

    int result = db_insert(name, event, category, year, path);
    
    if (result == 1) {
        printf("[OK] Challenge '");
        print_safe(name);
        printf("' berhasil ditambahkan!\n");
        return 0;
    } else if (result == 0) {
        fprintf(stderr, "[!] Gagal: Challenge dengan path tersebut sudah ada di database.\n");
        return 1;
    } else {
        fprintf(stderr, "[x] Gagal menambahkan challenge ke database (SQL Error).\n");
        return 1;
    }
}
