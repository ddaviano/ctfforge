#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_inspect.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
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

    printf("Binary   : ");
    print_safe(target);
    putchar('\n');
    printf("Arch     : %s (%s, %s)\n", info->arch, info->endian, info->type);
    printf("PIE      : %s\n", info->pie ? "Enabled" : "Disabled");
    printf("NX       : %s\n", info->nx ? "Enabled" : "Disabled");
    printf("RELRO    : %s\n", relro_str);
    printf("Canary   : %s\n", info->canary ? "Found" : "Not found");
    printf("Stripped : %s\n", info->stripped ? "Yes" : "No");
    if (info->interp[0] != '\0') {
        printf("Interp   : ");
        print_safe(info->interp);
        putchar('\n');
    }
    if (info->rpath[0] != '\0') {
        printf("RUNPATH  : ");
        print_safe(info->rpath);
        putchar('\n');
    }
    if (info->sinks[0] != '\0') {
        printf("Imports  : ");
        print_safe(info->sinks);
        putchar('\n');
    }
    if (info->win_syms[0] != '\0') {
        printf("Win Syms : ");
        print_safe(info->win_syms);
        putchar('\n');
    }
    if (libc_path && libc_path[0] != '\0') {
        printf("Libc     : ");
        print_safe(libc_path);
        putchar('\n');
    }
    if (ld_path && ld_path[0] != '\0') {
        printf("Linker   : ");
        print_safe(ld_path);
        putchar('\n');
    }
    if (has_dockerfile) {
        puts("Docker   : Dockerfile detected");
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
            fprintf(stderr, "Error: Gagal membaca database.\n");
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
        fprintf(stderr, "Error: Gagal menganalisis ELF.\n");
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
