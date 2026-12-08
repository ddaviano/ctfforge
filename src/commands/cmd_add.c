#include "../../include/cmd_add.h"
#include "../../include/ctfforge.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int cmd_add(int argc, char *argv[]) {
    const char *name = NULL, *event = NULL, *path = NULL, *remote = "";
    ChallengeCategory category = CATEGORY_UNKNOWN;
    int year = 0;
    int opt;

    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    static const struct option options[] = {
        {"name", required_argument, NULL, 'n'},
        {"event", required_argument, NULL, 'e'},
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {"path", required_argument, NULL, 'p'},
        {"remote", required_argument, NULL, 'r'},
        {NULL, 0, NULL, 0}};

    while ((opt = getopt_long(sub_argc, sub_argv, "n:e:c:y:p:r:", options,
                              NULL)) != -1) {
        switch (opt) {
        case 'n': name = optarg; break;
        case 'e': event = optarg; break;
        case 'p': path = optarg; break;
        case 'r': remote = optarg; break;
        case 'c':
            if (!parse_category(optarg, &category)) {
                ui_err("kategori harus pwn/rev/web/crypto/forensics/misc/osint");
                return 1;
            }
            break;
        case 'y':
            if (!parse_year_str(optarg, &year)) {
                ui_err("tahun harus angka antara 2000-2100");
                return 1;
            }
            break;
        case '?':
            ui_err("Opsi tidak dikenali");
            return 1;
        }
    }

    if (!name || name[0] == '\0' || !event || event[0] == '\0' || !path ||
        path[0] == '\0' || category == CATEGORY_UNKNOWN || year == 0) {
        ui_err("Field --name, --event, --category, --year, --path wajib diisi dan tidak boleh kosong.");
        return 1;
    }

    if (has_control_chars(name) || has_control_chars(event) ||
        has_control_chars(path) || has_control_chars(remote)) {
        ui_err("Input tidak boleh mengandung karakter kontrol.");
        return 1;
    }

    if (strstr(path, "..") != NULL) {
        ui_err("Path tidak boleh mengandung '..' (Path Traversal)");
        return 1;
    }

    char norm_path[512] = {0};
    if (!resolve_real_path(path, norm_path, sizeof(norm_path))) {
        ui_err("Path tidak ditemukan atau tidak valid.");
        return 1;
    }

    char bin_path[512] = {0};
    char elf_summary[256] = {0};
    elf_try_triage_path(norm_path, bin_path, sizeof(bin_path), elf_summary,
                        sizeof(elf_summary));

    Challenge c = {
        .name = (char *)name,
        .event = (char *)event,
        .category = category,
        .year = (unsigned int)year,
        .path = norm_path,
        .status = STATUS_TODO,
        .notes = "",
        .binary_path = bin_path,
        .elf_summary = elf_summary,
        .flag = "",
        .remote = (char *)remote,
    };
    int result = db_insert_ex(&c);

    if (result == 1) {
        ui_ok("Challenge '%s' berhasil ditambahkan!", name);
        return 0;
    } else if (result == 0) {
        ui_err("Challenge dengan path tersebut sudah ada di database.");
        return 1;
    } else {
        ui_err("Gagal menambahkan challenge ke database (SQL Error).");
        return 1;
    }
}
