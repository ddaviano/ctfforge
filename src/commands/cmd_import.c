#include "../../include/ctfforge.h"
#include "../../include/ingest.h"
#include "../../include/storage.h"
#include <getopt.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

int cmd_import(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: ctfforge import <url>\n");
        return 1;
    } 

        const char *url = argv[2];
    char filename[256] = {0};
    char filepath[512] = {0};

    get_filename_from_url(url, filename, sizeof(filename));

    system("mkdir -p challenges");

    snprintf(filepath, sizeof(filepath), "challenges/%s", filename);

    printf("Mengundah dari %s...\n", url);

    if (!download_file(url, filepath)) {
        fprintf(stderr, "[x] Gagal mengunduh file dari URL\n");
        return 1;
    }

    printf("[DONE] File disimpan di: %s\n", filepath);

    if (strstr(filename, ".zip") || strstr(filename, ".tar") ||
        strstr(filename, ".gz")) {
        char extract_dir[512];
        snprintf(extract_dir, sizeof(extract_dir), "challenges/%.*s",
                 (int)(strlen(filename) - 4), filename);

        mkdir(extract_dir, 0777);

        printf("[INFO] Mengekstrak %s ke %s...\n", filename, extract_dir);

        if (extract_archive(filepath, extract_dir)) {
            printf("[DONE] Ekstrak berhasil!\n");
            remove(filepath);
            snprintf(filepath, sizeof(filepath), "%s", extract_dir);

            char *dot = strrchr(filename, '.');
            if (dot)
                *dot = '\0';

        } else {
            fprintf(stderr, "[FAIL] Gagal Mengekstrak archive.\n");
            return 1;
        }
    }

    if (db_insert(filename, "Imported Challenge", CATEGORY_PWN, 2025,
                  filepath)) {
        printf("[DONE] Challenge berhasil ditambahkan ke database\n");
        return 0;
    } else {
        fprintf(stderr, "[WARN] File sudah ada di database\n");
        return 1;
    }
}
