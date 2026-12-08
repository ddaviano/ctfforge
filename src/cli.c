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
#include "../include/cmd_gadgets.h"
#include "../include/cmd_writeup.h"
#include "../include/storage.h"
#include "../include/utils.h"
#include "../include/ui.h"
#include "../include/cmd_tui.h"
#include <stdio.h>
#include <string.h>

void print_help(void) {
    int color = ui_use_color();
    if (color) {
        printf("\n  \033[1m\033[38;2;247;168;184mctfforge\033[0m  \033[2mLocal CTF Challenge Manager & ELF Triage\033[0m\n\n");
        printf("  \033[1mUsage\033[0m\n");
        printf("    ctfforge <command> [options]\n\n");
        printf("  \033[1mIngest & Manage\033[0m\n");
        printf("    add       Add a local challenge manually\n");
        printf("    import    Download and extract challenge archive from URL\n");
        printf("    scan      Recursively scan and bulk-import local ELF folders\n");
        printf("    list      List and filter challenges (-c, -y, -s, -e, -x, --json)\n");
        printf("    show      Show challenge details (--json)\n");
        printf("    edit      Update challenge metadata, status, or notes\n");
        printf("    delete    Remove challenge from DB (--purge to delete files)\n\n");
        printf("  \033[1mTriage & Exploit\033[0m\n");
        printf("    inspect   Inspect ELF protections, symbols, and companions\n");
        printf("    patch     Copy binary to <bin>_patched and apply local ld/RPATH\n");
        printf("    template  Generate solve.py, notes.md, and flag.txt.example\n");
        printf("    gadgets   Scan ELF for common ROP gadgets and target strings (--json)\n");
        printf("    tui       Launch interactive terminal dashboard\n");
        printf("    run       Execute solve.py inside challenge dir (--remote, --gdb)\n");
        printf("    writeup   Generate Jekyll markdown writeup draft (-o file, --force)\n");
        printf("    note      Append timestamped note or open notes.md in $EDITOR\n");
        printf("    solve     Mark challenge solved (-f flag, --wip, --undo)\n");
        printf("    path      Print challenge or binary path (--bin)\n");
        printf("    stats     Show solve progress statistics (--json)\n\n");
    } else {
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
        puts("  scan <dir> [options]       Bulk scan and import local ELF challenges");
        puts("  edit <id> [options]        Edit challenge metadata/status/notes");
        puts("  note <id> [text...]        Append note or open notes.md in $EDITOR");
        puts("  patch <id>                 Patch binary interpreter & RPATH via patchelf");
        puts("  inspect <id|path>          Inspect ELF protections (checksec)");
        puts("  template <id> [--force]    Generate solve.py & notes.md");
        puts("  run <id> [--remote] [--gdb] Execute solve.py in challenge dir");
        puts("  solve <id> [options]       Update status (-f flag, --wip, --undo)");
        puts("  path <id> [--bin]          Print challenge or binary path");
        puts("  tui                        Launch interactive terminal dashboard");
        puts("  stats [--json]             Show local CTF solve statistics");
        puts("  delete <id> [--purge]      Remove challenge from DB (and disk)");
        printf("  \033[1mMeta\033[0m\n");
        printf("    --help, -h     Show this help\n");
        printf("    --version, -v  Show version\n\n");    
    }
}
int ctfforge_cli(int argc, char *argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    } else if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_help();
        return 0;
    } else if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        puts("CTFForge v0.14.0");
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
    } else if (strcmp(argv[1], "gadgets") == 0) {
        rc = cmd_gadgets(argc, argv);
    } else if (strcmp(argv[1], "writeup") == 0){
        rc = cmd_writeup(argc, argv);
    } else if(strcmp(argv[1], "tui") == 0) {
        rc = cmd_tui(argc, argv);
    } else {
        fprintf(stderr, "Unknown Command: %s\n", argv[1]);
        rc = 1;
    }

    db_close();
    return rc;
}
