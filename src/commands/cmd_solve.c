#include "../../include/cmd_solve.h"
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

    static const struct option options[] = {
        {"flag", required_argument, NULL, 'f'},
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
        case 1001:
            target_status = STATUS_IN_PROGRESS;
            break;
        case 1002:
            target_status = STATUS_TODO;
            break;
        case '?':
        default:
            fprintf(
                stderr,
                "Usage: ctfforge solve <id> [-f|--flag <flag>] [--wip|--undo]\n");
            return 1;
        }
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr,
                "Usage: ctfforge solve <id> [-f|--flag <flag>] [--wip|--undo]\n");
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

    chal.status = target_status;
    char *old_flag = NULL;
    if (new_flag != NULL) {
        old_flag = chal.flag;
        chal.flag = (char *)new_flag;
    }

    int upd = db_update(&chal);
    if (new_flag != NULL) {
        chal.flag = old_flag;
    }

    if (upd != 1) {
        db_free_challenge(&chal);
        ui_err("Gagal memperbarui status challenge.");
        return 1;
    }

    if (new_flag && new_flag[0] != '\0') {
        ui_ok("Challenge '%s' ditandai %s (flag tersimpan).", chal.name,
              status_to_str(target_status));
    } else {
        ui_ok("Challenge '%s' ditandai %s.", chal.name,
              status_to_str(target_status));
    }

    db_free_challenge(&chal);
    return 0;
}
