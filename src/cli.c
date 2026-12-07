#include "../include/ctfforge.h"
#include "../include/cmd_add.h"
#include "../include/cmd_delete.h"
#include "../include/cmd_edit.h"
#include "../include/cmd_import.h"
#include "../include/cmd_inspect.h"
#include "../include/cmd_list.h"
#include "../include/cmd_path.h"
#include "../include/cmd_show.h"
#include "../include/cmd_solve.h"
#include "../include/cmd_stats.h"
#include "../include/cmd_run.h"
#include "../include/cmd_note.h"
#include "../include/cmd_template.h"
#include "../include/cmd_patch.h"
#include "../include/cmd_scan.h"
#include "../include/storage.h"
#include "../include/utils.h"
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
    puts("  show <id> [--json]         Show challenge detail");
    puts("  add [options]              Add a new challenge manually");
    puts("  import <url> [options]     Import challenge from URL");
    puts("  edit <id> [options]        Edit challenge metadata/status/notes");
    puts("  run <id> [--remote] [--gdb] Execute solve.py in challenge dir");
    puts("  solve <id> [options]       Update status (-f flag, --wip, --undo)");
    puts("  delete <id> [--purge]      Remove challenge from DB (and disk)");
    puts("  path <id> [--bin]          Print challenge or binary path");
    puts("  note <id> [text...]        Append note or open notes.md in $EDITOR");
    puts("  patch <id>                 Patch binary interpreter & RPATH via patchelf");
    puts("  scan <dir> [options]       Bulk scan and import local ELF challenges");
    puts("  inspect <id|path>          Inspect ELF protections (checksec)");
    puts("  template <id> [--force]    Generate solve.py & notes.md");
    puts("  stats [--json]             Show local CTF solve statistics");
    puts("  --help, -h                 Show this help");
    puts("  --version, -v              Show version");
    puts("");
    puts("List options:");
    puts("  -c, --category <pwn|rev>   Filter by category");
    puts("  -y, --year <YYYY>          Filter by year (2000-2100)");
    puts("  -s, --status <todo|wip|solved>  Filter by status");
    puts("  -e, --event <keyword>      Filter by event");
    puts("  -x, --elf <keyword>        Filter by ELF summary (e.g. 'No PIE')");
    puts("  --json                     Output JSON array");
    puts("  <keyword...>               Search by name");
    puts("");
    puts("Examples:");
    puts("  ctfforge list -c pwn -s todo -x 'No PIE'");
    puts("  ctfforge import https://example.com/chall.zip -e picoCTF -y 2026");
    puts("  ctfforge inspect 1");
    puts("  ctfforge solve 1 -f 'CTF{pwned}'");
    puts("  ctfforge stats");
}

int ctfforge_cli(int argc, char *argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    } else if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_help();
        return 0;
    } else if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        puts("CTFForge v0.9.0");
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
    } else if (strcmp(argv[1], "edit") == 0) {
        rc = cmd_edit(argc, argv);
    } else if (strcmp(argv[1], "solve") == 0) {
        rc = cmd_solve(argc, argv);
    } else if (strcmp(argv[1], "delete") == 0) {
        rc = cmd_delete(argc, argv);
    } else if (strcmp(argv[1], "path") == 0) {
        rc = cmd_path(argc, argv);
    } else if (strcmp(argv[1], "inspect") == 0) {
        rc = cmd_inspect(argc, argv);
    } else if (strcmp(argv[1], "template") == 0) {
        rc = cmd_template(argc, argv);
    } else if (strcmp(argv[1], "stats") == 0) {
        rc = cmd_stats(argc, argv);
    } else if (strcmp(argv[1], "run") == 0) {
        rc = cmd_run(argc, argv);
    } else if (strcmp(argv[1], "note") == 0) {
        rc = cmd_note(argc, argv);
    } else if (strcmp(argv[1], "patch") == 0) {
        rc = cmd_patch(argc, argv);
    } else if (strcmp(argv[1], "scan") == 0) {
        rc = cmd_scan(argc, argv);
    } else {
        fprintf(stderr, "Unknown Command: %s\n", argv[1]);
        rc = 1;
    }

    db_close();
    return rc;
}
