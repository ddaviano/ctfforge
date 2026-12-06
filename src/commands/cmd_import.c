#define _POSIX_C_SOURCE 200809L
#include "../../include/ctfforge.h"
#include "../../include/ingest.h"
#include "../../include/storage.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

static void print_safe(const char *str) {
    if (!str) return;
    for (int i = 0; str[i] != '\0'; i++) {
        if (str[i] >= 32 && str[i] <= 126) {
            putchar(str[i]);
        }
    }
}

int cmd_import(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: ctfforge import <url>\n");
        return 1;
    } 

    const char *url = argv[2];
    char filename[256] = {0};
    char filepath[512] = {0};

    get_filename_from_url(url, filename, sizeof(filename));

    for (int i = 0; filename[i] != '\0'; i++) {
        if (filename[i] == '?' || filename[i] == '#' || filename[i] == '\\' || filename[i] == '/') {
            filename[i] = '_';
        }
    }
    if (strstr(filename, "..") != NULL) {
        fprintf(stderr, "Error: Nama file dari URL tidak valid (Path Traversal).\n");
        return 1;
    }
    if (strlen(filename) == 0) {
        strcpy(filename, "downloaded_file");
    }

    mkdir("challenges", 0777);

    snprintf(filepath, sizeof(filepath), "challenges/%s", filename);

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

    size_t len = strlen(filename);
    int is_archive = 0;
    int ext_len = 0;

    if (len > 4 && strcmp(filename + len - 4, ".zip") == 0) {
        is_archive = 1; ext_len = 4;
    } else if (len > 4 && strcmp(filename + len - 4, ".tar") == 0) {
        is_archive = 1; ext_len = 4;
    } else if (len > 7 && strcmp(filename + len - 7, ".tar.gz") == 0) {
        is_archive = 1; ext_len = 7;
    } else if (len > 4 && strcmp(filename + len - 4, ".tgz") == 0) {
        is_archive = 1; ext_len = 4;
    } else if (len > 3 && strcmp(filename + len - 3, ".gz") == 0) {
        is_archive = 1; ext_len = 3;
    }

    if (is_archive) {
        char extract_dir[512];
        snprintf(extract_dir, sizeof(extract_dir), "challenges/%.*s", (int)(len - ext_len), filename);

        mkdir(extract_dir, 0777);

        printf("[INFO] Mengekstrak %s ke %s...\n", filename, extract_dir);

        if (extract_archive(filepath, extract_dir)) {
            printf("[DONE] Ekstrak berhasil!\n");
            remove(filepath);
            snprintf(filepath, sizeof(filepath), "%s", extract_dir);

            filename[len - ext_len] = '\0';
        } else {
            fprintf(stderr, "[FAIL] Gagal Mengekstrak archive. File zip dihapus.\n");
            remove(filepath);
            return 1;
        }
    }

    int result = db_insert(filename, "Imported Challenge", CATEGORY_PWN, 2025, filepath);
    
    if (result == 1) {
        printf("[DONE] Challenge berhasil ditambahkan ke database\n");
        return 0;
    } else if (result == 0) {
        fprintf(stderr, "[WARN] Challenge dengan path tersebut sudah ada di database.\n");
        return 1;
    } else {
        fprintf(stderr, "[FAIL] Terjadi kesalahan SQL saat menyimpan ke database.\n");
        return 1;
    }
}
