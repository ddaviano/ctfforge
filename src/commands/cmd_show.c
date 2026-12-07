#include "../../include/cmd_show.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <string.h>

int cmd_show(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    int json_mode = 0;
    static const struct option options[] = {
        {"json", no_argument, NULL, 1000}, {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "", options, NULL)) != -1) {
        if (opt == 1000) {
            json_mode = 1;
        } else {
            fprintf(stderr, "Usage: ctfforge show <id> [--json]\n");
            return 1;
        }
    }

    unsigned int target_id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &target_id)) {
        fprintf(stderr, "Usage: ctfforge show <id> [--json]\n");
        return 1;
    }

    Challenge chal;
    int rc = db_get_by_id(target_id, &chal);
    if (rc < 0) {
        ui_err("Gagal membaca database.");
        return 1;
    }
    if (rc == 0) {
        fprintf(stderr, "Challenge dengan ID %u tidak ditemukan.\n", target_id);
        return 1;
    }

    if (json_mode) {
        fprint_challenge_json(stdout, &chal);
        putchar('\n');
        db_free_challenge(&chal);
        return 0;
    }

    int color = ui_use_color();
    int st_tone = (chal.status == STATUS_SOLVED)        ? 1
                  : (chal.status == STATUS_IN_PROGRESS) ? 2
                                                        : 5;

    char title_buf[256];
    snprintf(title_buf, sizeof(title_buf), "#%u · %s", chal.id, chal.name);
    if (color) {
        ui_header(title_buf, status_to_str(chal.status));
    }

    char id_buf[16];
    snprintf(id_buf, sizeof(id_buf), "%u", chal.id);
    char year_buf[16];
    snprintf(year_buf, sizeof(year_buf), "%u", chal.year);

    ui_kv("ID", id_buf, 0);
    ui_kv("Name", chal.name, 0);
    ui_kv("Event", chal.event, 0);
    ui_kv("Category", category_to_str(chal.category),
          chal.category == CATEGORY_PWN ? 4 : 0);
    ui_kv("Year", year_buf, 0);
    ui_kv("Path", chal.path, 0);
    ui_kv("Status", status_to_str(chal.status), st_tone);

    if ((chal.remote && chal.remote[0] != '\0') ||
        (chal.flag && chal.flag[0] != '\0') ||
        (chal.notes && chal.notes[0] != '\0') ||
        (chal.binary_path && chal.binary_path[0] != '\0') ||
        (chal.elf_summary && chal.elf_summary[0] != '\0')) {
        if (color) {
            ui_section("Workspace");
        }
    }

    if (chal.remote && chal.remote[0] != '\0') {
        ui_kv("Remote", chal.remote, 0);
    }
    if (chal.flag && chal.flag[0] != '\0') {
        ui_kv("Flag", chal.flag, 1);
    }
    if (chal.notes && chal.notes[0] != '\0') {
        ui_kv("Notes", chal.notes, 0);
    }
    if (chal.binary_path && chal.binary_path[0] != '\0') {
        ui_kv("Binary", chal.binary_path, 0);
    }
    if (chal.elf_summary && chal.elf_summary[0] != '\0') {
        ui_kv("ELF", chal.elf_summary, 4);
    }

    if (color) {
        putchar('\n');
    }

    db_free_challenge(&chal);
    return 0;
}
