#include "../../include/ctfforge.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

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
        {NULL, 0, NULL, 0}};

    while ((opt = getopt_long(argc, argv, "n:e:c:y:p:", options, NULL)) != -1) {
        switch (opt) {
        case 'n':
            name = optarg;
            break;
        case 'e':
            event = optarg;
            break;
        case 'p':
            path = optarg;
            break;
        case 'c':
            if (strcmp(optarg, "pwn") == 0)
                category = CATEGORY_PWN;
            else if (strcmp(optarg, "rev") == 0)
                category = CATEGORY_REV;
            else {
                fprintf(stderr, "Error: kategori harus pwn/rev\n");
                return 1;
            }
            break;
        case 'y':
            if (!is_valid_number(optarg)) {
                fprintf(stderr, "Error: tahun harus angka\n");
                return 1;
            }
            year = atoi(optarg);
            break;
        case '?':
            fprintf(stderr, "Error: Opsi tidak dikenali\n");
            return 1;
        }
    }

    if (!name || !event || !path || category == 0 || year == 0) {
        fprintf(stderr, "Error: Field --name, --event, --category, --year, "
                        "--path wajib diisi.\n");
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
