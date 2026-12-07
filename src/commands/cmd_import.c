#define _POSIX_C_SOURCE 200809L
#include "../../include/ctfforge.h"
#include "../../include/elf_triage.h"
#include "../../include/ingest.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

static int is_safe_filename_char(unsigned char c) {
    return isalnum(c) || c == '.' || c == '_' || c == '-';
}

static int sanitize_filename(char *filename, size_t max_len) {
    if (!filename || max_len == 0) {
        return 0;
    }
    if (strcmp(filename, ".") == 0 || strcmp(filename, "..") == 0 ||
        strstr(filename, "..") != NULL) {
        return 0;
    }

    for (size_t i = 0; filename[i] != '\0'; i++) {
        if (!is_safe_filename_char((unsigned char)filename[i])) {
            filename[i] = '_';
        }
    }

    if (filename[0] == '-') {
        filename[0] = '_';
    }

    if (filename[0] == '\0') {
        snprintf(filename, max_len, "downloaded_file");
    }

    if (strcmp(filename, ".") == 0 || strcmp(filename, "..") == 0 ||
        strstr(filename, "..") != NULL) {
        return 0;
    }

    return 1;
}

int cmd_import(int argc, char *argv[]) {
    const char *custom_name = NULL;
    const char *event = "Imported Challenge";
    const char *remote = "";
    ChallengeCategory category = CATEGORY_PWN;
    int year = 2025;

    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    static const struct option options[] = {
        {"name", required_argument, NULL, 'n'},
        {"event", required_argument, NULL, 'e'},
        {"category", required_argument, NULL, 'c'},
        {"year", required_argument, NULL, 'y'},
        {"remote", required_argument, NULL, 'r'},
        {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "n:e:c:y:r:", options,
                              NULL)) != -1) {
        switch (opt) {
        case 'n':
            if (optarg[0] == '\0' || has_control_chars(optarg)) {
                fprintf(stderr, "Error: Nama tidak valid.\n");
                return 1;
            }
            custom_name = optarg;
            break;
        case 'e':
            if (optarg[0] == '\0' || has_control_chars(optarg)) {
                fprintf(stderr, "Error: Event tidak valid.\n");
                return 1;
            }
            event = optarg;
            break;
        case 'c':
            if (!parse_category(optarg, &category)) {
                fprintf(stderr, "Error: kategori harus pwn/rev\n");
                return 1;
            }
            break;
        case 'y':
            if (!parse_year_str(optarg, &year)) {
                fprintf(stderr, "Error: tahun harus angka antara 2000-2100\n");
                return 1;
            }
            break;
        case 'r':
            if (has_control_chars(optarg)) {
                fprintf(stderr,
                        "Error: Remote tidak boleh mengandung karakter kontrol.\n");
                return 1;
            }
            remote = optarg;
            break;
        case '?':
        default:
            fprintf(stderr, "Error: Opsi import tidak dikenali\n");
            return 1;
        }
    }

    if (optind >= sub_argc || optind + 1 != sub_argc) {
        fprintf(
            stderr,
            "Usage: ctfforge import <url> [-n name] [-e event] [-c pwn|rev] "
            "[-y year] [-r host:port]\n");
        return 1;
    }

    const char *url = sub_argv[optind];
    char filename[256] = {0};
    char filepath[512] = {0};

    get_filename_from_url(url, filename, sizeof(filename));

    if (!sanitize_filename(filename, sizeof(filename))) {
        fprintf(stderr,
                "Error: Nama file dari URL tidak valid (Path Traversal).\n");
        return 1;
    }

    if (mkdir("challenges", 0750) != 0) {
        if (errno != EEXIST) {
            perror("Error: Gagal membuat folder challenges");
            return 1;
        }
        struct stat dir_st;
        if (lstat("challenges", &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
            fprintf(stderr,
                    "Error: 'challenges' bukan direktori yang valid.\n");
            return 1;
        }
    }

    int fp_len = snprintf(filepath, sizeof(filepath), "challenges/%s", filename);
    if (fp_len < 0 || (size_t)fp_len >= sizeof(filepath)) {
        fprintf(stderr, "Error: Path file tujuan terlalu panjang.\n");
        return 1;
    }

    struct stat existing_st;
    if (lstat(filepath, &existing_st) == 0) {
        fprintf(stderr, "Error: File tujuan sudah ada: ");
        fprint_safe(stderr, filepath);
        fputc('\n', stderr);
        return 1;
    }

    size_t len = strlen(filename);
    int is_archive = 0;
    int ext_len = 0;

    if (len > 4 && strcmp(filename + len - 4, ".zip") == 0) {
        is_archive = 1;
        ext_len = 4;
    } else if (len > 4 && strcmp(filename + len - 4, ".tar") == 0) {
        is_archive = 1;
        ext_len = 4;
    } else if (len > 7 && strcmp(filename + len - 7, ".tar.gz") == 0) {
        is_archive = 1;
        ext_len = 7;
    } else if (len > 4 && strcmp(filename + len - 4, ".tgz") == 0) {
        is_archive = 1;
        ext_len = 4;
    } else if (len > 3 && strcmp(filename + len - 3, ".gz") == 0) {
        is_archive = 1;
        ext_len = 3;
    }

    char extract_dir[512] = {0};
    if (is_archive) {
        int ed_len = snprintf(extract_dir, sizeof(extract_dir), "challenges/%.*s",
                              (int)(len - (size_t)ext_len), filename);
        if (ed_len < 0 || (size_t)ed_len >= sizeof(extract_dir)) {
            fprintf(stderr, "Error: Path ekstrak tujuan terlalu panjang.\n");
            return 1;
        }
        if (lstat(extract_dir, &existing_st) == 0) {
            fprintf(stderr, "Error: Folder ekstrak tujuan sudah ada: ");
            fprint_safe(stderr, extract_dir);
            fputc('\n', stderr);
            return 1;
        }
    }

    printf("Mengunduh dari ");
    print_safe(url);
    printf("...\n");

    if (!download_file(url, filepath)) {
        fprintf(stderr, "[x] Gagal mengunduh file dari URL\n");
        return 1;
    }

    printf("[DONE] File disimpan di: ");
    print_safe(filepath);
    printf("\n");

    if (is_archive) {
        if (mkdir(extract_dir, 0750) != 0) {
            perror("[FAIL] Gagal membuat folder ekstrak");
            remove(filepath);
            return 1;
        }

        printf("[INFO] Mengekstrak ");
        print_safe(filename);
        printf(" ke ");
        print_safe(extract_dir);
        printf("...\n");

        if (extract_archive(filepath, extract_dir)) {
            printf("[DONE] Ekstrak berhasil!\n");
            remove(filepath);
            snprintf(filepath, sizeof(filepath), "%s", extract_dir);
            filename[len - (size_t)ext_len] = '\0';
        } else {
            fprintf(stderr,
                    "[FAIL] Gagal Mengekstrak archive. File dibersihkan.\n");
            remove(filepath);
            remove_dir_recursive(extract_dir);
            return 1;
        }
    }

    const char *final_name = custom_name ? custom_name : filename;
    char bin_path[512] = {0};
    char elf_summary[256] = {0};
    elf_try_triage_path(filepath, bin_path, sizeof(bin_path), elf_summary,
                        sizeof(elf_summary));

    Challenge c = {
        .name = (char *)final_name,
        .event = (char *)event,
        .category = category,
        .year = (unsigned int)year,
        .path = filepath,
        .status = STATUS_TODO,
        .notes = "",
        .binary_path = bin_path,
        .elf_summary = elf_summary,
        .flag = "",
        .remote = (char *)remote,
    };
    int result = db_insert_ex(&c);

    if (result == 1) {
        printf("[DONE] Challenge berhasil ditambahkan ke database\n");
        return 0;
    }

    if (is_archive) {
        remove_dir_recursive(extract_dir);
    } else {
        remove(filepath);
    }

    if (result == 0) {
        fprintf(
            stderr,
            "[WARN] Challenge dengan path tersebut sudah ada di database.\n");
        return 1;
    } else {
        fprintf(
            stderr,
            "[FAIL] Terjadi kesalahan SQL saat menyimpan ke database.\n");
        return 1;
    }
}
