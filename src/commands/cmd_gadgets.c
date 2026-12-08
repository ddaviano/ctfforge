#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_gadgets.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_json_str(const char *s) {
    if (!s) {
        return;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        switch (*p) {
        case '"':
            fputs("\\\"", stdout);
            break;
        case '\\':
            fputs("\\\\", stdout);
            break;
        case '\b':
            fputs("\\b", stdout);
            break;
        case '\f':
            fputs("\\f", stdout);
            break;
        case '\n':
            fputs("\\n", stdout);
            break;
        case '\r':
            fputs("\\r", stdout);
            break;
        case '\t':
            fputs("\\t", stdout);
            break;
        default:
            if (*p < 0x20) {
                fprintf(stdout, "\\u%04x", *p);
            } else {
                putchar(*p);
            }
            break;
        }
    }
}

static void print_gadgets_json(const char *bin_path,
                               const ElfGadgetReport *rep) {
    printf("{\"binary\":\"");
    print_json_str(bin_path);
    printf("\",\"arch\":\"");
    print_json_str(rep->arch);
    printf("\",\"pie\":%s,\"gadgets\":[", rep->pie ? "true" : "false");

    for (size_t i = 0; i < rep->gadget_count; i++) {
        if (i > 0) putchar(',');
        printf("{\"addr\":\"0x%llx\",\"disasm\":\"", rep->gadgets[i].vaddr);
        print_json_str(rep->gadgets[i].disasm);
        printf("\"}");
    }

    printf("],\"strings\":[");
    for (size_t i = 0; i < rep->string_count; i++) {
        if (i > 0) putchar(',');
        printf("{\"addr\":\"0x%llx\",\"value\":\"", rep->strings[i].vaddr);
        print_json_str(rep->strings[i].value);
        printf("\"}");
    }
    puts("]}");
}

int cmd_gadgets(int argc, char *argv[]) {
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
            fprintf(stderr, "Usage: ctfforge gadgets <id|path> [--json]\n");
            return 1;
        }
    }

    if (optind >= sub_argc || optind + 1 != sub_argc ||
        sub_argv[optind][0] == '\0') {
        fprintf(stderr, "Usage: ctfforge gadgets <id|path> [--json]\n");
        return 1;
    }

    const char *arg = sub_argv[optind];
    unsigned int id = 0;
    int from_db = 0;
    Challenge chal;
    memset(&chal, 0, sizeof(chal));

    const char *scan_target = arg;
    if (parse_positive_id(arg, &id)) {
        int rc = db_get_by_id(id, &chal);
        if (rc < 0) {
            ui_err("Gagal membaca database.");
            return 1;
        }
        if (rc == 0) {
            fprintf(stderr, "Challenge dengan ID %u tidak ditemukan.\n", id);
            return 1;
        }
        from_db = 1;
        scan_target =
            (chal.binary_path && chal.binary_path[0] != '\0') ? chal.binary_path
                                                              : chal.path;
    }

    char bin_path[512] = {0};
    if (!elf_find_challenge_binary(scan_target, bin_path, sizeof(bin_path))) {
        if (!from_db || chal.binary_path[0] == '\0' ||
            !elf_find_challenge_binary(chal.path, bin_path, sizeof(bin_path))) {
            ui_err("Tidak ditemukan file ELF valid di target.");
            if (from_db) db_free_challenge(&chal);
            return 1;
        }
    }

    if (from_db) {
        db_free_challenge(&chal);
    }

    ElfGadgetReport rep;
    if (!elf_scan_gadgets(bin_path, &rep)) {
        ui_err("Gagal memindai gadget dari ELF: %s", bin_path);
        return 1;
    }

    if (json_mode) {
        print_gadgets_json(bin_path, &rep);
        return 0;
    }

    int color = ui_use_color();
    if (color) {
        ui_header("ROP Gadgets & Strings", rep.arch);
    }
    ui_kv("Binary", bin_path, 0);
    ui_kv("Base", rep.pie ? "PIE (relative offsets)" : "Non-PIE (virtual addresses)",
          rep.pie ? 2 : 1);

    if (color) {
        ui_section("Gadgets");
    }
    if (rep.gadget_count == 0) {
        puts("  (tidak ada gadget standar ditemukan)");
    } else {
        for (size_t i = 0; i < rep.gadget_count; i++) {
            char addr_buf[32];
            snprintf(addr_buf, sizeof(addr_buf), "0x%08llx",
                     rep.gadgets[i].vaddr);
            ui_kv(addr_buf, rep.gadgets[i].disasm, 4);
        }
    }

    if (color) {
        ui_section("Target Strings");
    }
    if (rep.string_count == 0) {
        puts("  (tidak ada string target ditemukan)");
    } else {
        for (size_t i = 0; i < rep.string_count; i++) {
            char addr_buf[32];
            snprintf(addr_buf, sizeof(addr_buf), "0x%08llx",
                     rep.strings[i].vaddr);
            ui_kv(addr_buf, rep.strings[i].value, 1);
        }
    }

    if (color) {
        putchar('\n');
    }
    return 0;
}
