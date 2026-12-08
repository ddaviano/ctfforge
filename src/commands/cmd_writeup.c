#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_writeup.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <ctype.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static void build_slug(const char *src, char *out, size_t out_sz) {
    if (!out || out_sz == 0) {
        return;
    }
    size_t j = 0;
    int prev_dash = 1;
    if (src) {
        for (size_t i = 0; src[i] != '\0' && j + 1 < out_sz; i++) {
            unsigned char c = (unsigned char)src[i];
            if (isalnum(c)) {
                out[j++] = (char)tolower(c);
                prev_dash = 0;
            } else if (!prev_dash) {
                out[j++] = '-';
                prev_dash = 1;
            }
        }
    }
    while (j > 0 && out[j - 1] == '-') {
        j--;
    }
    if (j == 0) {
        snprintf(out, out_sz, "challenge");
    } else {
        out[j] = '\0';
    }
}

static void today_iso(char *buf, size_t buf_sz) {
    time_t now = time(NULL);
    struct tm tm_now;
    if (now != (time_t)-1 && localtime_r(&now, &tm_now) != NULL) {
        if (strftime(buf, buf_sz, "%Y-%m-%d", &tm_now) > 0) {
            return;
        }
    }
    snprintf(buf, buf_sz, "2026-01-01");
}

static char *read_file_all(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > 1024 * 1024) {
        return NULL;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t nr = fread(buf, 1, sz, fp);
    fclose(fp);
    buf[nr] = '\0';
    return buf;
}

static void fputs_redacted(FILE *fp, const char *text, const char *flag) {
    if (!text) {
        return;
    }
    size_t flen = (flag && flag[0] != '\0') ? strlen(flag) : 0;
    const char *p = text;
    while (*p != '\0') {
        if (flen > 0 && strncmp(p, flag, flen) == 0) {
            fputs("<REDACTED>", fp);
            p += flen;
        } else {
            fputc(*p, fp);
            p++;
        }
    }
}

static void resolve_challenge_dir(const char *chal_path, char *dir_out,
                                  size_t dir_sz) {
    struct stat st;
    if (lstat(chal_path, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(dir_out, dir_sz, "%s", chal_path);
        return;
    }
    const char *slash = strrchr(chal_path, '/');
    if (slash && slash != chal_path) {
        size_t dlen = (size_t)(slash - chal_path);
        if (dlen < dir_sz) {
            memcpy(dir_out, chal_path, dlen);
            dir_out[dlen] = '\0';
            return;
        }
    }
    snprintf(dir_out, dir_sz, ".");
}

int cmd_writeup(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    const char *out_arg = NULL;
    int force = 0;
    static const struct option options[] = {
        {"output", required_argument, NULL, 'o'},
        {"force", no_argument, NULL, 1000},
        {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "o:", options, NULL)) != -1) {
        if (opt == 'o') {
            if (optarg[0] == '\0' || has_control_chars(optarg)) {
                ui_err("Path output tidak valid.");
                return 1;
            }
            out_arg = optarg;
        } else if (opt == 1000) {
            force = 1;
        } else {
            fprintf(stderr,
                    "Usage: ctfforge writeup <id> [-o <file>] [--force]\n");
            return 1;
        }
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr,
                "Usage: ctfforge writeup <id> [-o <file>] [--force]\n");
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

    char date_str[32];
    today_iso(date_str, sizeof(date_str));

    char out_path[512];
    if (out_arg) {
        snprintf(out_path, sizeof(out_path), "%s", out_arg);
    } else {
        char slug[128];
        build_slug(chal.name, slug, sizeof(slug));
        snprintf(out_path, sizeof(out_path), "%s-%s.md", date_str, slug);
    }

    struct stat out_st;
    if (lstat(out_path, &out_st) == 0) {
        if (!force || S_ISLNK(out_st.st_mode)) {
            ui_err("File output sudah ada: %s (gunakan --force untuk menimpa).",
                   out_path);
            db_free_challenge(&chal);
            return 1;
        }
    }

    char chal_dir[512] = {0};
    resolve_challenge_dir(chal.path, chal_dir, sizeof(chal_dir));

    char notes_file[640];
    char solve_file[640];
    snprintf(notes_file, sizeof(notes_file), "%s/notes.md", chal_dir);
    snprintf(solve_file, sizeof(solve_file), "%s/solve.py", chal_dir);

    char *notes_content = read_file_all(notes_file);
    char *solve_content = read_file_all(solve_file);

    char event_slug[64];
    build_slug(chal.event, event_slug, sizeof(event_slug));

    FILE *fp = fopen(out_path, "w");
    if (!fp) {
        perror("Error: Gagal membuat file writeup");
        free(notes_content);
        free(solve_content);
        db_free_challenge(&chal);
        return 1;
    }

    fprintf(fp, "---\nlayout: post\ntitle: \"Writeup: ");
    fputs_redacted(fp, chal.name, chal.flag);
    fprintf(fp, " (");
    fputs_redacted(fp, chal.event, chal.flag);
    fprintf(fp, " %u)\"\ndate: %s\ncategories: [ctf, %s]\ntags: [%s, %s]\n---\n\n",
            chal.year, date_str, category_to_str(chal.category),
            category_to_str(chal.category), event_slug);

    fputs("## Challenge Overview\n\n", fp);
    fputs("| Field | Value |\n| :--- | :--- |\n", fp);
    fputs("| **Event** | ", fp);
    fputs_redacted(fp, chal.event, chal.flag);
    fprintf(fp, " (%u) |\n", chal.year);
    fprintf(fp, "| **Category** | `%s` |\n", category_to_str(chal.category));
    if (chal.remote && chal.remote[0] != '\0') {
        fputs("| **Remote** | `", fp);
        fputs_redacted(fp, chal.remote, chal.flag);
        fputs("` |\n", fp);
    }
    if (chal.elf_summary && chal.elf_summary[0] != '\0') {
        fputs("| **ELF Checksec** | `", fp);
        fputs_redacted(fp, chal.elf_summary, chal.flag);
        fputs("` |\n", fp);
    }

    fputs("\n## Observations & Analysis\n\n", fp);
    if (notes_content && notes_content[0] != '\0') {
        fputs_redacted(fp, notes_content, chal.flag);
        if (notes_content[strlen(notes_content) - 1] != '\n') {
            fputc('\n', fp);
        }
    } else if (chal.notes && chal.notes[0] != '\0') {
        fputs("- ", fp);
        fputs_redacted(fp, chal.notes, chal.flag);
        fputc('\n', fp);
    } else {
        fputs("TODO: Describe vulnerability analysis and exploitation steps.\n",
              fp);
    }

    fputs("\n## Exploit Script (`solve.py`)\n\n```python\n", fp);
    if (solve_content && solve_content[0] != '\0') {
        fputs_redacted(fp, solve_content, chal.flag);
        if (solve_content[strlen(solve_content) - 1] != '\n') {
            fputc('\n', fp);
        }
    } else {
        fputs("# TODO: Paste exploit script here\n", fp);
    }
    fputs("```\n", fp);

    fclose(fp);
    free(notes_content);
    free(solve_content);
    db_free_challenge(&chal);

    ui_ok("Writeup Jekyll dibuat di: %s", out_path);
    return 0;
}
