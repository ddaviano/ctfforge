#include "../include/ctfforge.h"
#include "../include/storage.h"
#include "../include/cmd_list.h"
#include "../include/utils.h"
#include "../include/cmd_show.h"
#include "../include/cmd_add.h"
#include "../include/cmd_import.h"
#include <stdio.h>
#include <string.h>

void print_help(void) {
    puts("CTFForge - Local CTF Challenge Manager");
    puts("");
    puts("Usage:");
    puts("  ctfforge <command> [options]");
    puts("");
    puts("Commands:");
    puts("  list                       List challenges");
    puts("  show <id>                  Show challenge detail");
    puts("  add [options]              Add a new challenge manually");
    puts("  import <url>               Import challenge from URL");
    puts("  --help, -h                 Show this help");
    puts("  --version, -v              Show version");
    puts("");
    puts("List options:");
    puts("  -c, --category <pwn|rev>   Filter by category");
    puts("  -y, --year <YYYY>          Filter by year (2000-2100)");
    puts("  <keyword...>               Search by name");
    puts("");
    puts("Examples:");
    puts("  ctfforge list");
    puts("  ctfforge list -c pwn");
    puts("  ctfforge list -c pwn -y 2025");
    puts("  ctfforge list buffer");
}

int ctfforge_cli(int argc, char *argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    } else if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_help();
        return 0;
    } else if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        puts("CTFForge v0.6.0");
        return 0;
    }

    char db_path[1024];
    if (!resolve_db_path(db_path, sizeof(db_path))) {
        fprintf(stderr, "Error: lokasi database tidak ditemukan\n");
        return 1;
    }

    if (!ensure_parent_dir(db_path)) {
        fprintf(stderr, "Error: tidak bisa membuat folder database\n");
        return 1;
    }

    if (!db_init(db_path)) {
        fprintf(stderr, "Error: Gagal membuka atau membuat database\n");
        return 1;
    }

    int rc = 0;
    if (strcmp(argv[1], "list") == 0) {
        rc = cmd_list(argc, argv);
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
