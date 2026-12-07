#include "../../include/cmd_show.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <string.h>

#define COLOR_PWN "\033[31m"
#define COLOR_REV "\033[33m"
#define COLOR_RESET "\033[0m"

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
        fprintf(stderr, "Error: Gagal membaca database.\n");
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

    printf("ID       : %u\n", chal.id);
    printf("Name     : ");
    print_safe(chal.name);
    putchar('\n');

    printf("Event    : ");
    print_safe(chal.event);
    putchar('\n');

    printf("Category : ");
    switch (chal.category) {
    case CATEGORY_PWN: printf(COLOR_PWN "pwn" COLOR_RESET "\n"); break;
    case CATEGORY_REV: printf(COLOR_REV "rev" COLOR_RESET "\n"); break;
    default: printf("Unknown\n"); break;
    }

    printf("Year     : %u\n", chal.year);

    printf("Path     : ");
    print_safe(chal.path);
    putchar('\n');

    printf("Status   : %s\n", status_to_str(chal.status));

    if (chal.remote && chal.remote[0] != '\0') {
        printf("Remote   : ");
        print_safe(chal.remote);
        putchar('\n');
    }
    if (chal.flag && chal.flag[0] != '\0') {
        printf("Flag     : ");
        print_safe(chal.flag);
        putchar('\n');
    }
    if (chal.notes && chal.notes[0] != '\0') {
        printf("Notes    : ");
        print_safe(chal.notes);
        putchar('\n');
    }
    if (chal.binary_path && chal.binary_path[0] != '\0') {
        printf("Binary   : ");
        print_safe(chal.binary_path);
        putchar('\n');
    }
    if (chal.elf_summary && chal.elf_summary[0] != '\0') {
        printf("ELF      : ");
        print_safe(chal.elf_summary);
        putchar('\n');
    }

    db_free_challenge(&chal);
    return 0;
}
