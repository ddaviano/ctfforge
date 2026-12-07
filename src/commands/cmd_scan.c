#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_scan.h"
#include "../../include/ctfforge.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <ctype.h>
#include <dirent.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define SCAN_MAX_DEPTH 5

typedef struct {
    const char *default_event;
    ChallengeCategory forced_cat;
    int forced_year;
    int added;
    int skipped;
    int failed;
} ScanCtx;

static void infer_name_from_path(const char *dir_path, char *out, size_t sz) {
    const char *base = strrchr(dir_path, '/');
    base = base ? base + 1 : dir_path;
    if (base[0] == '\0' || strcmp(base, ".") == 0) {
        snprintf(out, sz, "Scanned Challenge");
        return;
    }
    snprintf(out, sz, "%s", base);
}

static ChallengeCategory infer_category_from_path(const char *dir_path,
                                                  ChallengeCategory forced) {
    if (forced != CATEGORY_UNKNOWN) {
        return forced;
    }
    char lower[512];
    size_t i = 0;
    for (; dir_path[i] != '\0' && i + 1 < sizeof(lower); i++) {
        lower[i] = (char)tolower((unsigned char)dir_path[i]);
    }
    lower[i] = '\0';

    if (strstr(lower, "/rev/") != NULL || strstr(lower, "/reverse/") != NULL ||
        strstr(lower, "/reversing/") != NULL) {
        return CATEGORY_REV;
    }
    return CATEGORY_PWN;
}

static unsigned int infer_year_from_path(const char *dir_path,
                                         int forced_year) {
    if (forced_year >= 2000 && forced_year <= 2100) {
        return (unsigned int)forced_year;
    }
    const char *p = dir_path;
    while (*p != '\0') {
        if (isdigit((unsigned char)p[0]) && isdigit((unsigned char)p[1]) &&
            isdigit((unsigned char)p[2]) && isdigit((unsigned char)p[3])) {
            int left_ok = (p == dir_path || !isdigit((unsigned char)p[-1]));
            int right_ok = !isdigit((unsigned char)p[4]);
            if (left_ok && right_ok) {
                char ybuf[5];
                memcpy(ybuf, p, 4);
                ybuf[4] = '\0';
                int y = 0;
                if (parse_year_str(ybuf, &y)) {
                    return (unsigned int)y;
                }
            }
        }
        p++;
    }
    return 2026;
}

static int detect_direct_elf_in_dir(const char *dir_path, char *out_bin,
                                    size_t bin_sz, char *out_summary,
                                    size_t sum_sz) {
    DIR *dir = opendir(dir_path);
    if (!dir) {
        return 0;
    }

    int best_score = 0;
    char best_bin[512] = {0};
    ElfTriage best_info;
    memset(&best_info, 0, sizeof(best_info));

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') {
            continue;
        }
        char child[512];
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            continue;
        }

        struct stat st;
        if (lstat(child, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }

        ElfTriage info;
        if (!elf_analyze_file(child, &info)) {
            continue;
        }

        int score = 10;
        if (strcmp(info.type, "EXEC") == 0 ||
            (strcmp(info.type, "DYN") == 0 && info.interp[0] != '\0')) {
            score += 50;
        } else if (strcmp(info.type, "DYN") == 0) {
            score += 20;
        }
        if (strstr(entry->d_name, ".so") == NULL) {
            score += 10;
        }

        if (score > best_score) {
            best_score = score;
            snprintf(best_bin, sizeof(best_bin), "%s", child);
            best_info = info;
        }
    }
    closedir(dir);

    if (best_score <= 0) {
        return 0;
    }

    snprintf(out_bin, bin_sz, "%s", best_bin);
    elf_format_summary(&best_info, out_summary, sum_sz);
    return 1;
}

static void register_scanned_dir(const char *dir_path, ScanCtx *ctx) {
    char bin_path[512] = {0};
    char elf_summary[256] = {0};
    if (!detect_direct_elf_in_dir(dir_path, bin_path, sizeof(bin_path),
                                  elf_summary, sizeof(elf_summary))) {
        return;
    }

    char norm_path[512] = {0};
    if (!normalize_path(dir_path, norm_path, sizeof(norm_path))) {
        ctx->failed++;
        return;
    }

    char name_buf[256];
    infer_name_from_path(norm_path, name_buf, sizeof(name_buf));
    if (has_control_chars(name_buf) || has_control_chars(norm_path)) {
        ctx->failed++;
        return;
    }

    ChallengeCategory cat =
        infer_category_from_path(norm_path, ctx->forced_cat);
    unsigned int year = infer_year_from_path(norm_path, ctx->forced_year);

    Challenge c = {
        .name = name_buf,
        .event = (char *)ctx->default_event,
        .category = cat,
        .year = year,
        .path = norm_path,
        .status = STATUS_TODO,
        .notes = "",
        .binary_path = bin_path,
        .elf_summary = elf_summary,
        .flag = "",
        .remote = "",
    };

    int ins = db_insert_ex(&c);
    if (ins == 1) {
        elf_ensure_executable(bin_path);
        if (ui_use_color()) {
            printf("  \033[38;2;247;168;184m+\033[0m ");
            print_safe(name_buf);
            printf("  \033[2m(%s, %u) · ", category_to_str(cat), year);
            print_safe(norm_path);
            puts("\033[0m");
        } else {
            printf("[+] Added: ");
            print_safe(name_buf);
            printf(" (%s, %u) -> ", category_to_str(cat), year);
            print_safe(norm_path);
            putchar('\n');
        }
        ctx->added++;
    } else if (ins == 0) {
        ctx->skipped++;
    } else {
        ctx->failed++;
    }
}

static void scan_recursive(const char *dir_path, int depth, ScanCtx *ctx) {
    if (depth > SCAN_MAX_DEPTH) {
        return;
    }

    register_scanned_dir(dir_path, ctx);

    DIR *dir = opendir(dir_path);
    if (!dir) {
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') {
            continue;
        }
        char child[512];
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            continue;
        }

        struct stat st;
        if (lstat(child, &st) != 0 || S_ISLNK(st.st_mode)) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            scan_recursive(child, depth + 1, ctx);
        }
    }
    closedir(dir);
}

int cmd_scan(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    const char *event = "CTF Archive";
    ChallengeCategory forced_cat = CATEGORY_UNKNOWN;
    int forced_year = 0;

    static const struct option options[] = {
        {"event", required_argument, NULL, 'e'},
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "e:c:y:", options, NULL)) !=
           -1) {
        switch (opt) {
        case 'e':
            if (optarg[0] == '\0' || has_control_chars(optarg)) {
                ui_err("Event tidak valid.");
                return 1;
            }
            event = optarg;
            break;
        case 'c':
            if (!parse_category(optarg, &forced_cat)) {
                ui_err("kategori harus pwn/rev");
                return 1;
            }
            break;
        case 'y':
            if (!parse_year_str(optarg, &forced_year)) {
                ui_err("tahun harus angka antara 2000-2100");
                return 1;
            }
            break;
        default:
            fprintf(stderr,
                    "Usage: ctfforge scan <dir> [-e event] [-c pwn|rev] [-y "
                    "year]\n");
            return 1;
        }
    }

    if (optind >= sub_argc || optind + 1 != sub_argc) {
        fprintf(
            stderr,
            "Usage: ctfforge scan <dir> [-e event] [-c pwn|rev] [-y year]\n");
        return 1;
    }

    const char *root_dir = sub_argv[optind];
    if (root_dir[0] == '\0' || has_control_chars(root_dir) ||
        strstr(root_dir, "..") != NULL) {
        ui_err("Path direktori tidak valid.");
        return 1;
    }

    char norm_root[512] = {0};
    if (!normalize_path(root_dir, norm_root, sizeof(norm_root))) {
        ui_err("Path terlalu panjang.");
        return 1;
    }

    struct stat st;
    if (lstat(norm_root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "Error: Direktori tidak ditemukan: ");
        fprint_safe(stderr, norm_root);
        fputc('\n', stderr);
        return 1;
    }

    ScanCtx ctx = {
        .default_event = event,
        .forced_cat = forced_cat,
        .forced_year = forced_year,
        .added = 0,
        .skipped = 0,
        .failed = 0,
    };

    scan_recursive(norm_root, 0, &ctx);

    ui_ok("Scan selesai: %d ditambahkan, %d dilewati (sudah ada), %d gagal.",
          ctx.added, ctx.skipped, ctx.failed);
    return ctx.failed > 0 ? 1 : 0;
}
