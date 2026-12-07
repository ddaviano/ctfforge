#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_inspect.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_elf_report(const char *target, const ElfTriage *info,
                             const char *libc_path, const char *ld_path,
                             int has_dockerfile) {
    const char *relro_str = (info->relro == 2)   ? "Full RELRO"
                            : (info->relro == 1) ? "Partial RELRO"
                                                 : "No RELRO";
    int relro_tone = (info->relro == 2) ? 1 : (info->relro == 1) ? 2 : 3;

    char arch_buf[64];
    snprintf(arch_buf, sizeof(arch_buf), "%s (%s, %s)", info->arch,
             info->endian, info->type);

    int color = ui_use_color();
    if (color) {
        ui_header("ELF Triage", info->arch);
    }

    ui_kv("Binary", target, 0);
    ui_kv("Arch", arch_buf, 0);

    if (color) {
        ui_section("Protections");
    }
    ui_kv_pair("PIE", info->pie ? "Enabled" : "Disabled",
               info->pie ? 1 : 3, "NX",
               info->nx ? "Enabled" : "Disabled", info->nx ? 1 : 3);
    ui_kv_pair("RELRO", relro_str, relro_tone, "Canary",
               info->canary ? "Found" : "Not found",
               info->canary ? 1 : 3);
    ui_kv("Stripped", info->stripped ? "Yes" : "No",
          info->stripped ? 2 : 1);

    if (info->interp[0] != '\0' || info->rpath[0] != '\0' ||
        info->sinks[0] != '\0' || info->win_syms[0] != '\0' ||
        (libc_path && libc_path[0] != '\0') ||
        (ld_path && ld_path[0] != '\0') || has_dockerfile) {
        if (color) {
            ui_section("Symbols & Companions");
        }
    }

    if (info->interp[0] != '\0') {
        ui_kv("Interp", info->interp, 0);
    }
    if (info->rpath[0] != '\0') {
        ui_kv("RUNPATH", info->rpath, 0);
    }
    if (info->sinks[0] != '\0') {
        ui_kv("Imports", info->sinks, 2);
    }
    if (info->win_syms[0] != '\0') {
        ui_kv("Win Syms", info->win_syms, 4);
    }
    if (libc_path && libc_path[0] != '\0') {
        ui_kv("Libc", libc_path, 4);
    }
    if (ld_path && ld_path[0] != '\0') {
        ui_kv("Linker", ld_path, 4);
    }
    if (has_dockerfile) {
        ui_kv("Docker", "Dockerfile detected", 5);
    }

    if (color) {
        putchar('\n');
    }
}

int cmd_inspect(int argc, char *argv[]) {
    if (argc < 3 || argv[2][0] == '\0') {
        fprintf(stderr, "Usage: ctfforge inspect <id|path>\n");
        return 1;
    }

    const char *arg = argv[2];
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
    char summary[256] = {0};
    if (!elf_find_challenge_binary(scan_target, bin_path, sizeof(bin_path))) {
        if (from_db && chal.binary_path[0] != '\0') {
            if (!elf_find_challenge_binary(chal.path, bin_path,
                                           sizeof(bin_path))) {
                fprintf(stderr, "Error: Tidak ditemukan file ELF valid di ");
                fprint_safe(stderr, chal.path);
                fputc('\n', stderr);
                db_free_challenge(&chal);
                return 1;
            }
        } else {
            fprintf(stderr, "Error: Tidak ditemukan file ELF valid di ");
            fprint_safe(stderr, scan_target);
            fputc('\n', stderr);
            if (from_db) {
                db_free_challenge(&chal);
            }
            return 1;
        }
    }

    ElfTriage info;
    if (!elf_analyze_file(bin_path, &info)) {
        ui_err("Gagal menganalisis ELF.");
        if (from_db) {
            db_free_challenge(&chal);
        }
        return 1;
    }

    char libc_path[512] = {0};
    char ld_path[512] = {0};
    int has_dockerfile = 0;
    elf_find_companions(from_db ? chal.path : arg, libc_path, sizeof(libc_path),
                        ld_path, sizeof(ld_path), &has_dockerfile);

    elf_format_summary(&info, summary, sizeof(summary));
    print_elf_report(bin_path, &info, libc_path, ld_path, has_dockerfile);

    if (from_db) {
        free(chal.binary_path);
        free(chal.elf_summary);
        chal.binary_path = bin_path;
        chal.elf_summary = summary;
        int upd = db_update(&chal);
        chal.binary_path = NULL;
        chal.elf_summary = NULL;
        db_free_challenge(&chal);
        if (upd != 1) {
            fprintf(stderr, "Warning: Gagal menyimpan hasil triage ke DB.\n");
            return 1;
        }
    }

    return 0;
}
