#include "../../include/cmd_edit.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int cmd_edit(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    const char *opt_name = NULL;
    const char *opt_event = NULL;
    const char *opt_path = NULL;
    const char *opt_notes = NULL;
    const char *opt_flag = NULL;
    const char *opt_remote = NULL;
    int has_cat = 0, has_year = 0, has_status = 0;
    ChallengeCategory opt_cat = CATEGORY_UNKNOWN;
    int opt_year = 0;
    ChallengeStatus opt_status = STATUS_TODO;
    int changed = 0;

    static const struct option options[] = {
        {"name", required_argument, NULL, 'n'},
        {"event", required_argument, NULL, 'e'},
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {"path", required_argument, NULL, 'p'},
        {"status", required_argument, NULL, 's'},
        {"flag", required_argument, NULL, 'f'},
        {"remote", required_argument, NULL, 'r'},
        {"notes", required_argument, NULL, 1000},
        {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "n:e:c:y:p:s:f:r:", options,
                              NULL)) != -1) {
        switch (opt) {
        case 'n':
            if (optarg[0] == '\0' || has_control_chars(optarg)) {
                fprintf(stderr, "Error: Nama tidak valid.\n");
                return 1;
            }
            opt_name = optarg;
            changed = 1;
            break;
        case 'e':
            if (optarg[0] == '\0' || has_control_chars(optarg)) {
                fprintf(stderr, "Error: Event tidak valid.\n");
                return 1;
            }
            opt_event = optarg;
            changed = 1;
            break;
        case 'c':
            if (!parse_category(optarg, &opt_cat)) {
                fprintf(stderr, "Error: kategori harus pwn/rev\n");
                return 1;
            }
            has_cat = 1;
            changed = 1;
            break;
        case 'y':
            if (!parse_year_str(optarg, &opt_year)) {
                fprintf(stderr, "Error: tahun harus angka antara 2000-2100\n");
                return 1;
            }
            has_year = 1;
            changed = 1;
            break;
        case 'p':
            if (optarg[0] == '\0' || has_control_chars(optarg) ||
                strstr(optarg, "..") != NULL) {
                fprintf(stderr, "Error: Path tidak valid.\n");
                return 1;
            }
            opt_path = optarg;
            changed = 1;
            break;
        case 's':
            if (!parse_status(optarg, &opt_status)) {
                fprintf(stderr, "Error: status harus todo/wip/solved\n");
                return 1;
            }
            has_status = 1;
            changed = 1;
            break;
        case 'f':
            if (has_control_chars(optarg)) {
                fprintf(stderr,
                        "Error: Flag tidak boleh mengandung karakter kontrol.\n");
                return 1;
            }
            opt_flag = optarg;
            changed = 1;
            break;
        case 'r':
            if (has_control_chars(optarg)) {
                fprintf(stderr,
                        "Error: Remote tidak boleh mengandung karakter kontrol.\n");
                return 1;
            }
            opt_remote = optarg;
            changed = 1;
            break;
        case 1000:
            if (has_control_chars(optarg)) {
                fprintf(
                    stderr,
                    "Error: Notes tidak boleh mengandung karakter kontrol.\n");
                return 1;
            }
            opt_notes = optarg;
            changed = 1;
            break;
        case '?':
        default:
            fprintf(stderr, "Error: Opsi tidak dikenali\n");
            return 1;
        }
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id) || !changed) {
        fprintf(stderr,
                "Usage: ctfforge edit <id> [-n name] [-e event] [-c pwn|rev] "
                "[-y year] [-p path] [-s todo|wip|solved] [-f flag] "
                "[-r host:port] [--notes text]\n");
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

    char norm_path[512] = {0};
    char bin_buf[512] = {0};
    char elf_buf[256] = {0};

    Challenge updated = chal;
    if (opt_name) updated.name = (char *)opt_name;
    if (opt_event) updated.event = (char *)opt_event;
    if (has_cat) updated.category = opt_cat;
    if (has_year) updated.year = (unsigned int)opt_year;
    if (has_status) updated.status = opt_status;
    if (opt_notes) updated.notes = (char *)opt_notes;
    if (opt_flag) updated.flag = (char *)opt_flag;
    if (opt_remote) updated.remote = (char *)opt_remote;
    if (opt_path) {
        if (!normalize_path(opt_path, norm_path, sizeof(norm_path))) {
            db_free_challenge(&chal);
            fprintf(stderr, "Error: Path terlalu panjang.\n");
            return 1;
        }
        updated.path = norm_path;
        if (elf_try_triage_path(norm_path, bin_buf, sizeof(bin_buf), elf_buf,
                                sizeof(elf_buf))) {
            updated.binary_path = bin_buf;
            updated.elf_summary = elf_buf;
        } else {
            updated.binary_path = "";
            updated.elf_summary = "";
        }
    }

    int upd = db_update(&updated);
    db_free_challenge(&chal);

    if (upd == 1) {
        printf("[OK] Challenge #%u berhasil diperbarui.\n", id);
        return 0;
    } else if (upd == -2) {
        fprintf(stderr, "Error: Path sudah dipakai oleh challenge lain.\n");
        return 1;
    } else {
        fprintf(stderr, "Error: Gagal memperbarui challenge.\n");
        return 1;
    }
}
