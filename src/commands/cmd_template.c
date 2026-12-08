#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_template.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static const char *pwntools_arch(const char *elf_arch) {
    if (!elf_arch) {
        return "amd64";
    }
    if (strcmp(elf_arch, "x86_64") == 0) {
        return "amd64";
    }
    if (strcmp(elf_arch, "x86") == 0) {
        return "i386";
    }
    if (strcmp(elf_arch, "riscv") == 0) {
        return "riscv64";
    }
    return elf_arch;
}

static void write_py_escaped(FILE *fp, const char *s) {
    if (!s) {
        return;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\'' || c == '\\') {
            fputc('\\', fp);
            fputc(c, fp);
        } else if (c >= 32 && c <= 126) {
            fputc(c, fp);
        }
    }
}

static const char *rel_or_orig(const char *target_dir, const char *full_path,
                               char *buf, size_t buf_sz) {
    size_t dlen = strlen(target_dir);
    if (strncmp(full_path, target_dir, dlen) == 0 && full_path[dlen] == '/') {
        snprintf(buf, buf_sz, "./%s", full_path + dlen + 1);
        return buf;
    }
    return full_path;
}

static void write_notes_md(const char *notes_path, const Challenge *chal,
                           const ElfTriage *info, int has_elf,
                           const char *libc_path, int force) {
    struct stat st;
    if (lstat(notes_path, &st) == 0) {
        if (!force || S_ISLNK(st.st_mode)) {
            return;
        }
    }

    FILE *fp = fopen(notes_path, "w");
    if (!fp) {
        return;
    }

    fputs("# ", fp);
    fprint_safe(fp, chal->name);
    fputs("\n\n- **Event**: ", fp);
    fprint_safe(fp, chal->event);
    fprintf(fp, " (%u)\n- **Category**: %s\n", chal->year,
            category_to_str(chal->category));
    if (chal->remote && chal->remote[0] != '\0') {
        fputs("- **Remote**: `", fp);
        fprint_safe(fp, chal->remote);
        fputs("`\n", fp);
    }
    if (chal->elf_summary && chal->elf_summary[0] != '\0') {
        fputs("- **ELF**: `", fp);
        fprint_safe(fp, chal->elf_summary);
        fputs("`\n", fp);
    }
    if (has_elf && info->sinks[0] != '\0') {
        fputs("- **Imports**: `", fp);
        fprint_safe(fp, info->sinks);
        fputs("`\n", fp);
    }
    if (has_elf && info->win_syms[0] != '\0') {
        fputs("- **Win Syms**: `", fp);
        fprint_safe(fp, info->win_syms);
        fputs("`\n", fp);
    }
    if (libc_path && libc_path[0] != '\0') {
        fputs("- **Libc**: `", fp);
        fprint_safe(fp, libc_path);
        fputs("`\n", fp);
    }
    fputs("\n## Observations\n\n- \n\n## Exploit / Solution\n\n- \n", fp);
    fclose(fp);
}

static void write_dummy_flag(const char *target_dir) {
    char real_flag[640];
    int rn = snprintf(real_flag, sizeof(real_flag), "%s/flag.txt", target_dir);
    if (rn > 0 && (size_t)rn < sizeof(real_flag)) {
        struct stat rst;
        if (lstat(real_flag, &rst) == 0) {
            return;
        }
    }

    char flag_path[640];
    int fn = snprintf(flag_path, sizeof(flag_path), "%s/flag.txt.example", target_dir);
    if (fn < 0 || (size_t)fn >= sizeof(flag_path)) {
        return;
    }

    struct stat st;
    if (lstat(flag_path, &st) == 0) {
        return;
    }

    FILE *fp = fopen(flag_path, "w");
    if (!fp) {
        return;
    }

    fputs("CTF{dummy_flag_for_local_testing}\n", fp);
    if (fclose(fp) == 0) {
        ui_ok("Contoh flag dibuat di: %s", flag_path);
    }
}

static void write_template_header(FILE *fp, const Challenge *chal) {
    fputs("#!/usr/bin/env python3\n", fp);
    fputs("# Challenge : ", fp);
    fprint_safe(fp, chal->name);
    fputs("\n# Event     : ", fp);
    fprint_safe(fp, chal->event);
    fprintf(fp, "\n# Category  : %s\n", category_to_str(chal->category));
    if (chal->elf_summary && chal->elf_summary[0] != '\0') {
        fputs("# ELF       : ", fp);
        fprint_safe(fp, chal->elf_summary);
        fputc('\n', fp);
    }
    fputc('\n', fp);
}

static void write_pwn_template(FILE *fp, const Challenge *chal,
                               const char *bin_ref, const char *libc_ref,
                               const char *arch, const char *endian,
                               const char *rhost, int rport) {
    write_template_header(fp, chal);

    fputs("from pwn import *\n\n", fp);
    fputs("context.arch = '", fp);
    fputs(arch, fp);
    fputs("'\ncontext.endian = '", fp);
    fputs(endian, fp);
    fputs("'\n\nBIN = '", fp);
    write_py_escaped(fp, bin_ref);
    fputs("'\nHOST = '", fp);
    write_py_escaped(fp, rhost);
    fprintf(fp, "'\nPORT = %d\n", rport);
    fputs("elf = context.binary = ELF(BIN, checksec=False)\n", fp);
    if (libc_ref) {
        fputs("libc = ELF('", fp);
        write_py_escaped(fp, libc_ref);
        fputs("', checksec=False)\n", fp);
    }
    fputs("\ndef start():\n", fp);
    fputs("    if args.REMOTE:\n", fp);
    fputs("        return remote(HOST, PORT)\n", fp);
    fputs("    if args.GDB:\n", fp);
    fputs("        return gdb.debug(BIN, gdbscript='b main\\nc')\n", fp);
    fputs("    return process(BIN)\n\n", fp);
    fputs("def main():\n", fp);
    fputs("    io = start()\n", fp);
    fputs("    io.interactive()\n\n", fp);
    fputs("if __name__ == '__main__':\n", fp);
    fputs("    main()\n", fp);
}

static void write_crypto_template(FILE *fp, const Challenge *chal,
                                  const char *rhost, int rport) {
    write_template_header(fp, chal);
    fputs("import math\n", fp);
    fputs("from Crypto.Util.number import bytes_to_long, long_to_bytes\n\n", fp);
    fputs("HOST = '", fp);
    write_py_escaped(fp, rhost);
    fprintf(fp, "'\nPORT = %d\n\n", rport);
    fputs("def main():\n", fp);
    if (chal->remote && chal->remote[0] != '\0') {
        fputs("    from pwn import remote\n", fp);
        fputs("    io = remote(HOST, PORT)\n", fp);
        fputs("    print(io.recvline().decode(errors='replace').strip())\n", fp);
        fputs("    io.close()\n", fp);
    } else {
        fputs("    # TODO: load ciphertext / public key from local challenge files\n", fp);
        fputs("    pass\n", fp);
    }
    fputs("\nif __name__ == '__main__':\n", fp);
    fputs("    main()\n", fp);
}

static void write_generic_template(FILE *fp, const Challenge *chal) {
    write_template_header(fp, chal);
    fputs("from pathlib import Path\n\n", fp);
    fputs("WORKDIR = Path(__file__).resolve().parent\n\n", fp);
    fputs("def main():\n", fp);
    fputs("    files = [p.name for p in WORKDIR.iterdir() if p.name not in {'solve.py', 'notes.md'}]\n", fp);
    fputs("    print('Artifacts:', files)\n\n", fp);
    fputs("if __name__ == '__main__':\n", fp);
    fputs("    main()\n", fp);
}

static void write_web_template(FILE *fp, const Challenge *chal) {
    write_template_header(fp, chal);
    const char *target_url = (chal->remote && chal->remote[0] != '\0')
                                 ? chal->remote
                                 : "http://127.0.0.1:8080";

    fputs("import re\n", fp);
    fputs("import requests\n\n", fp);
    fputs("URL = '", fp);
    write_py_escaped(fp, target_url);
    fputs("'\n", fp);
    fputs("FLAG_RE = re.compile(r'[A-Za-z0-9_]+\\{[^}]+\\}')\n\n", fp);
    fputs("def extract_flag(text: str):\n", fp);
    fputs("    m = FLAG_RE.search(text)\n", fp);
    fputs("    return m.group(0) if m else None\n\n", fp);
    fputs("def main():\n", fp);
    fputs("    s = requests.Session()\n", fp);
    fputs("    r = s.get(URL, timeout=10)\n", fp);
    fputs("    print(f'[{r.status_code}] len={len(r.text)}')\n", fp);
    fputs("    flag = extract_flag(r.text)\n", fp);
    fputs("    if flag:\n", fp);
    fputs("        print('[FLAG]', flag)\n\n", fp);
    fputs("if __name__ == '__main__':\n", fp);
    fputs("    main()\n", fp);
}

int cmd_template(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    int force = 0;
    static const struct option options[] = {
        {"force", no_argument, NULL, 1000}, {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "", options, NULL)) != -1) {
        if (opt == 1000) {
            force = 1;
        } else {
            fprintf(stderr, "Usage: ctfforge template <id> [--force]\n");
            return 1;
        }
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr, "Usage: ctfforge template <id> [--force]\n");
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

    struct stat st;
    if (lstat(chal.path, &st) != 0) {
        ui_err("Path challenge tidak ditemukan di disk: %s", chal.path);
        db_free_challenge(&chal);
        return 1;
    }

    char target_dir[512] = {0};
    if (S_ISDIR(st.st_mode)) {
        snprintf(target_dir, sizeof(target_dir), "%s", chal.path);
    } else if (S_ISREG(st.st_mode)) {
        const char *slash = strrchr(chal.path, '/');
        if (slash && slash != chal.path) {
            size_t dlen = (size_t)(slash - chal.path);
            if (dlen >= sizeof(target_dir)) {
                ui_err("Path direktori terlalu panjang.");
                db_free_challenge(&chal);
                return 1;
            }
            memcpy(target_dir, chal.path, dlen);
            target_dir[dlen] = '\0';
        } else {
            snprintf(target_dir, sizeof(target_dir), ".");
        }
    } else {
        ui_err("Path challenge bukan file/direktori valid.");
        db_free_challenge(&chal);
        return 1;
    }

    char solve_path[640];
    char notes_path[640];
    int sn = snprintf(solve_path, sizeof(solve_path), "%s/solve.py", target_dir);
    int nn = snprintf(notes_path, sizeof(notes_path), "%s/notes.md", target_dir);
    if (sn < 0 || (size_t)sn >= sizeof(solve_path) || nn < 0 ||
        (size_t)nn >= sizeof(notes_path)) {
        ui_err("Path output terlalu panjang.");
        db_free_challenge(&chal);
        return 1;
    }

    struct stat out_st;
    if (lstat(solve_path, &out_st) == 0) {
        if (!force || S_ISLNK(out_st.st_mode)) {
            ui_err("solve.py sudah ada (gunakan --force untuk menimpa file regular).");
            db_free_challenge(&chal);
            return 1;
        }
    }

    char rel_bin[512] = {0};
    const char *bin_ref = "./chall";
    if (chal.binary_path && chal.binary_path[0] != '\0') {
        bin_ref = rel_or_orig(target_dir, chal.binary_path, rel_bin,
                              sizeof(rel_bin));
    }

    char libc_path[512] = {0};
    char rel_libc[512] = {0};
    elf_find_companions(chal.path, libc_path, sizeof(libc_path), NULL, 0, NULL);
    const char *libc_ref = NULL;
    if (libc_path[0] != '\0') {
        libc_ref =
            rel_or_orig(target_dir, libc_path, rel_libc, sizeof(rel_libc));
    }

    ElfTriage info;
    int has_elf = 0;
    const char *arch = "amd64";
    const char *endian = "little";
    if (chal.binary_path && chal.binary_path[0] != '\0' &&
        elf_analyze_file(chal.binary_path, &info)) {
        has_elf = 1;
        arch = pwntools_arch(info.arch);
        endian = (strcmp(info.endian, "BE") == 0) ? "big" : "little";
    }

    char rhost[256] = "127.0.0.1";
    int rport = 1337;
    if (chal.remote && chal.remote[0] != '\0') {
        parse_remote_endpoint(chal.remote, rhost, sizeof(rhost), &rport);
    }

    FILE *fp = fopen(solve_path, "w");
    if (!fp) {
        perror("Error: Gagal membuat solve.py");
        db_free_challenge(&chal);
        return 1;
    }

    switch (chal.category) {
    case CATEGORY_WEB:
        write_web_template(fp, &chal);
        break;
    case CATEGORY_CRYPTO:
        write_crypto_template(fp, &chal, rhost, rport);
        break;
    case CATEGORY_FORENSICS:
    case CATEGORY_MISC:
    case CATEGORY_OSINT:
        write_generic_template(fp, &chal);
        break;
    case CATEGORY_PWN:
    case CATEGORY_REV:
    default:
        write_pwn_template(fp, &chal, bin_ref, libc_ref, arch, endian, rhost,
                           rport);
        break;
    }

    int close_rc = fclose(fp);
    if (close_rc != 0) {
        ui_err("Gagal menulis solve.py dengan sempurna.");
        db_free_challenge(&chal);
        return 1;
    }

    write_notes_md(notes_path, &chal, &info, has_elf, libc_ref, force);
    if (chal.category == CATEGORY_PWN || chal.category == CATEGORY_REV) {
        write_dummy_flag(target_dir);
    }
    if (has_elf && chal.binary_path && chal.binary_path[0] != '\0') {
        elf_ensure_executable(chal.binary_path);
    }

    db_free_challenge(&chal);

    ui_ok("Template dibuat di: %s", solve_path);
    return 0;
}
