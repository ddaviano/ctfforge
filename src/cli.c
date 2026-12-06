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
    if (!db_init("ctfforge.db")) {
        return 1;
    }
    db_seed_if_empty();

    int rc = 0;

    if (argc < 2) {
        print_help();
    } else if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_help();
    } else if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        puts("CTFForge v0.6.0"); // Versi baru
    } else if (strcmp(argv[1], "list") == 0) {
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
