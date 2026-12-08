#include "../../include/cmd_solve.h"
#include "../../include/sha256.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <string.h>

int cmd_solve(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    ChallengeStatus target_status = STATUS_SOLVED;
    const char *new_flag = NULL;
    int set_verifier_mode = 0;

    static const struct option options[] = {
        {"flag", required_argument, NULL, 'f'},
        {"set-flag", required_argument, NULL, 1003},
        {"wip", no_argument, NULL, 1001},
        {"undo", no_argument, NULL, 1002},
        {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "f:", options, NULL)) != -1) {
        switch (opt) {
        case 'f':
            if (has_control_chars(optarg)) {
                ui_err("Flag tidak boleh mengandung karakter kontrol.");
                return 1;
            }
            new_flag = optarg;
            break;
        case 1003:
            if (optarg[0] == '\0' || has_control_chars(optarg)) {
                ui_err("Flag verifier tidak boleh kosong atau mengandung karakter kontrol.");
                return 1;
            }
            new_flag = optarg;
            set_verifier_mode = 1;
            break;
        case 1001:
            target_status = STATUS_IN_PROGRESS;
            break;
        case 1002:
            target_status = STATUS_TODO;
            break;
        case '?':
        default:
            fprintf(stderr,
                    "Usage: ctfforge solve <id> [-f|--flag <flag>] "
                    "[--set-flag <flag>] [--wip|--undo]\n");
            return 1;
        }
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr,
                "Usage: ctfforge solve <id> [-f|--flag <flag>] "
                "[--set-flag <flag>] [--wip|--undo]\n");
        return 1;
    }

    Challenge chal;
    int rc = db_get_by_id(id, &chal);
    if (rc < 0) {
        ui_err("Gagal membaca database.");
        return 1;
    }
    if (rc == 0) {
        fprintf(stderr, "Challenge dengan ID %u tidak ditemukan.\n", id);
        return 1;
    }

    if (set_verifier_mode) {
        char digest_hex[SHA256_HEX_LEN];
        sha256_hex(new_flag, strlen(new_flag), digest_hex);

        char *old_hash = chal.flag_hash;
        chal.flag_hash = digest_hex;
        chal.attempts = 0;

        int upd = db_update(&chal);
        chal.flag_hash = old_hash;

        if (upd != 1) {
            db_free_challenge(&chal);
            ui_err("Gagal menyimpan SHA-256 flag verifier.");
            return 1;
        }

        ui_ok("Flag verifier (SHA-256) tersimpan untuk '%s'.", chal.name);
        db_free_challenge(&chal);
        return 0;
    }

    int has_verifier = (chal.flag_hash != NULL && chal.flag_hash[0] != '\0');
    if (has_verifier && target_status == STATUS_SOLVED) {
        if (new_flag == NULL || new_flag[0] == '\0') {
            db_free_challenge(&chal);
            ui_err("Challenge ini memiliki flag verifier; kirim tebakan dengan -f <flag>.");
            return 1;
        }

        chal.attempts++;
        char submitted_hex[SHA256_HEX_LEN];
        sha256_hex(new_flag, strlen(new_flag), submitted_hex);

        if (!sha256_equal_ct(submitted_hex, chal.flag_hash)) {
            if (chal.status == STATUS_TODO) {
                chal.status = STATUS_IN_PROGRESS;
            }
            db_update(&chal);
            ui_err("Flag salah untuk '%s' (percobaan #%u). Coba lagi!",
                   chal.name, chal.attempts);
            db_free_challenge(&chal);
            return 1;
        }
    }

    chal.status = target_status;
    char *old_flag = NULL;
    if (new_flag != NULL) {
        old_flag = chal.flag;
        chal.flag = (char *)new_flag;
    } else if (target_status == STATUS_TODO) {
        old_flag = chal.flag;
        chal.flag = "";
    }

    int upd = db_update(&chal);
    if (old_flag != NULL) {
        chal.flag = old_flag;
    }

    if (upd != 1) {
        db_free_challenge(&chal);
        ui_err("Gagal memperbarui status challenge.");
        return 1;
    }

    if (new_flag && new_flag[0] != '\0') {
        if (has_verifier) {
            ui_ok("Flag benar! '%s' ditandai solved (percobaan #%u).",
                  chal.name, chal.attempts);
        } else {
            ui_ok("Challenge '%s' ditandai %s (flag tersimpan).", chal.name,
                  status_to_str(target_status));
            ui_warn("Tidak ada flag_hash verifier untuk challenge ini (mode pencatat langsung; gunakan --set-flag untuk mengaktifkan verifikasi SHA-256).");
        }
    } else {
        ui_ok("Challenge '%s' ditandai %s.", chal.name,
              status_to_str(target_status));
    }

    db_free_challenge(&chal);
    return 0;
}
