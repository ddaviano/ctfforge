#include "../../include/cmd_path.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <string.h>

int cmd_path(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    int want_bin = 0;
    static const struct option options[] = {
        {"bin", no_argument, NULL, 1000}, {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "", options, NULL)) != -1) {
        if (opt == 1000) {
            want_bin = 1;
        } else {
            fprintf(stderr, "Usage: ctfforge path <id> [--bin]\n");
            return 1;
        }
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr, "Usage: ctfforge path <id> [--bin]\n");
        return 1;
    }

    Challenge chal;
    int rc = db_get_by_id(id, &chal);
    if (rc < 0) {
        fprintf(stderr, "Error: Gagal membaca database.\n");
        return 1;
    }
    if (rc == 0) {
        fprintf(stderr, "Challenge dengan ID %u tidak ditemukan.\n", id);
        return 1;
    }

    const char *out = want_bin ? chal.binary_path : chal.path;
    if (!out || out[0] == '\0') {
        fprintf(stderr, "Error: Binary ELF belum terdeteksi untuk ID %u.\n",
                id);
        db_free_challenge(&chal);
        return 1;
    }

    print_safe(out);
    putchar('\n');
    db_free_challenge(&chal);
    return 0;
}
