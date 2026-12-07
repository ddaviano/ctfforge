#define _POSIX_C_SOURCE 200809L
#include "../include/ingest.h"
#include <curl/curl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <archive.h>
#include <archive_entry.h>

static size_t write_callback(void *ptr, size_t size, size_t nmemb, void *stream) {
    return fwrite(ptr, size, nmemb, (FILE *)stream);
}

int download_file(const char *url, const char *output_path) {
    CURL *curl;
    FILE *fp;
    CURLcode res;
    long http_code = 0;

    curl = curl_easy_init();
    if (!curl) return 0;

    fp = fopen(output_path, "wb");
    if (!fp) {
        curl_easy_cleanup(curl);
        return 0;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, fp);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE, 100L * 1024 * 1024);

    if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https") != CURLE_OK || curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https") != CURLE_OK || curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L) != CURLE_OK) {
        fclose(fp);
        curl_easy_cleanup(curl);
        remove(output_path);
        return 0;
    } 

    res = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    
    fclose(fp);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || http_code >= 400) {
        remove(output_path);
        return 0;
    }

    return 1;
}

void get_filename_from_url(const char *url, char *output, size_t max_len) {
    if (max_len > 0) output[0] = '\0';
    const char *last_slash = strrchr(url, '/');
    if (last_slash && *(last_slash + 1) != '\0') {
        strncpy(output, last_slash + 1, max_len - 1);
        output[max_len - 1] = '\0';
    } else {
        strncpy(output, "downloaded_file", max_len - 1);
        output[max_len - 1] = '\0';
    }
}

int extract_archive(const char *archive_path, const char *dest_dir) {
    struct archive *a;
    struct archive *ext;
    struct archive_entry *entry;
    int r;
    int success = 1;

    a = archive_read_new();
    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);
    
    ext = archive_write_disk_new();
    archive_write_disk_set_options(ext, 
        ARCHIVE_EXTRACT_TIME | 
        ARCHIVE_EXTRACT_PERM | 
        ARCHIVE_EXTRACT_SECURE_NODOTDOT | 
        ARCHIVE_EXTRACT_SECURE_SYMLINKS | 
        ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS);

    if ((r = archive_read_open_filename(a, archive_path, 10240))) {
        fprintf(stderr, "Gagal membuka archive: %s\n", archive_error_string(a));
        archive_read_free(a);
        archive_write_free(ext);
        return 0;
    }

    while (1) {
        r = archive_read_next_header(a, &entry);
        if (r == ARCHIVE_EOF) break;
        if (r < ARCHIVE_WARN) {
            fprintf(stderr, "Error baca header: %s\n", archive_error_string(a));
            success = 0;
            break;
        }

        const char *currentFile = archive_entry_pathname(entry);
        char full_path[1024];
        int len = snprintf(full_path, sizeof(full_path), "%s/%s", dest_dir, currentFile);
        
        if (len >= (int)sizeof(full_path)) {
            fprintf(stderr, "Error: Path terlalu panjang (Truncated): %s\n", currentFile);
            success = 0;
            break;
        }
        
        archive_entry_set_pathname(entry, full_path);

        r = archive_write_header(ext, entry);
        if (r < ARCHIVE_OK) {
            fprintf(stderr, "Warning: %s\n", archive_error_string(ext));
            success = 0;
        } else if (archive_entry_size(entry) > 0) {
            const void *buff;
            size_t size;
            la_int64_t offset;
            while (1) {
                r = archive_read_data_block(a, &buff, &size, &offset);
                if (r == ARCHIVE_EOF) break;
                if (r < ARCHIVE_OK) {
                    fprintf(stderr, "Error write data: %s\n", archive_error_string(a));
                    success = 0;
                    break;
                }
                archive_write_data_block(ext, buff, size, offset);
            }
        }
        archive_write_finish_entry(ext);
        if (!success) break;
    }

    archive_read_close(a);
    archive_read_free(a);
    archive_write_close(ext);
    archive_write_free(ext);

    return success;
}
