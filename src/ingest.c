#define _POSIX_C_SOURCE 200809L
#include "../include/ingest.h"
#include "../include/utils.h"
#include <archive.h>
#include <archive_entry.h>
#include <curl/curl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef struct {
    FILE *fp;
    unsigned long long bytes_written;
    unsigned long long max_bytes;
    int overflow;
} DownloadState;

static size_t write_callback(void *ptr, size_t size, size_t nmemb,
                             void *userdata) {
    DownloadState *state = (DownloadState *)userdata;
    if (!state || !state->fp) {
        return 0;
    }
    if (size != 0 && nmemb > SIZE_MAX / size) {
        state->overflow = 1;
        return 0;
    }

    size_t total = size * nmemb;
    if ((unsigned long long)total > state->max_bytes - state->bytes_written) {
        state->overflow = 1;
        return 0;
    }

    size_t written = fwrite(ptr, 1, total, state->fp);
    state->bytes_written += written;
    return written;
}

int download_file(const char *url, const char *output_path) {
    CURL *curl;
    FILE *fp;
    CURLcode res;
    long http_code = 0;

    if (!url || !output_path || output_path[0] == '\0') {
        return 0;
    }

    curl = curl_easy_init();
    if (!curl)
        return 0;

    fp = fopen(output_path, "wb");
    if (!fp) {
        curl_easy_cleanup(curl);
        return 0;
    }

    DownloadState state = {
        .fp = fp,
        .bytes_written = 0,
        .max_bytes = INGEST_MAX_DOWNLOAD_BYTES,
        .overflow = 0,
    };

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &state);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE,
                     (curl_off_t)INGEST_MAX_DOWNLOAD_BYTES);

    if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https") !=
            CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https") !=
            CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L) != CURLE_OK) {
        fclose(fp);
        curl_easy_cleanup(curl);
        remove(output_path);
        return 0;
    }

    res = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    int close_rc = fclose(fp);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || http_code >= 400 || state.overflow ||
        close_rc != 0) {
        remove(output_path);
        return 0;
    }

    return 1;
}

void get_filename_from_url(const char *url, char *output, size_t max_len) {
    if (!output || max_len == 0) {
        return;
    }
    output[0] = '\0';

    if (!url || url[0] == '\0') {
        snprintf(output, max_len, "downloaded_file");
        return;
    }

    size_t path_end = strcspn(url, "?#");
    const char *path_start = url;
    const char *scheme = strstr(url, "://");
    if (scheme != NULL && (size_t)(scheme - url) < path_end) {
        path_start = scheme + 3;
    }

    const char *last_slash = NULL;
    for (size_t i = path_end; i > (size_t)(path_start - url); i--) {
        if (url[i - 1] == '/') {
            last_slash = &url[i - 1];
            break;
        }
    }

    if (last_slash != NULL) {
        const char *name_start = last_slash + 1;
        size_t name_len = (size_t)((url + path_end) - name_start);
        if (name_len > 0) {
            size_t copy_len =
                (name_len < max_len - 1) ? name_len : (max_len - 1);
            memcpy(output, name_start, copy_len);
            output[copy_len] = '\0';
            return;
        }
    }

    snprintf(output, max_len, "downloaded_file");
}

static int is_safe_archive_relpath(const char *path) {
    if (!path || path[0] == '\0') {
        return 0;
    }
    if (path[0] == '/' || path[0] == '\\') {
        return 0;
    }
    if (has_control_chars(path)) {
        return 0;
    }

    const char *seg_start = path;
    for (const char *p = path;; p++) {
        if (*p == '\\') {
            return 0;
        }
        if (*p == '/' || *p == '\0') {
            size_t seg_len = (size_t)(p - seg_start);
            if (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
                return 0;
            }
            if (*p == '\0') {
                break;
            }
            seg_start = p + 1;
        }
    }
    return 1;
}

int extract_archive(const char *archive_path, const char *dest_dir) {
    struct archive *a;
    struct archive *ext;
    struct archive_entry *entry;
    int r;
    int success = 1;
    int entry_count = 0;
    unsigned long long total_bytes = 0;

    if (!archive_path || !dest_dir || dest_dir[0] == '\0') {
        return 0;
    }

    a = archive_read_new();
    ext = archive_write_disk_new();
    if (!a || !ext) {
        if (a)
            archive_read_free(a);
        if (ext)
            archive_write_free(ext);
        return 0;
    }

    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);

    archive_write_disk_set_options(
        ext, ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM |
                 ARCHIVE_EXTRACT_SECURE_NODOTDOT |
                 ARCHIVE_EXTRACT_SECURE_SYMLINKS);

    if ((r = archive_read_open_filename(a, archive_path, 10240))) {
        fprintf(stderr, "Gagal membuka archive: %s\n", archive_error_string(a));
        archive_read_free(a);
        archive_write_free(ext);
        return 0;
    }

    while (1) {
        r = archive_read_next_header(a, &entry);
        if (r == ARCHIVE_EOF)
            break;
        if (r < ARCHIVE_WARN) {
            fprintf(stderr, "Error baca header: %s\n", archive_error_string(a));
            success = 0;
            break;
        }

        entry_count++;
        if (entry_count > INGEST_MAX_EXTRACT_ENTRIES) {
            fprintf(stderr,
                    "Error: Jumlah entry archive melebihi batas (%d)\n",
                    INGEST_MAX_EXTRACT_ENTRIES);
            success = 0;
            break;
        }

        const char *currentFile = archive_entry_pathname(entry);
        if (!is_safe_archive_relpath(currentFile)) {
            fprintf(stderr, "Error: Path entry archive tidak aman\n");
            success = 0;
            break;
        }

        mode_t ftype = archive_entry_filetype(entry);
        if ((ftype != AE_IFREG && ftype != AE_IFDIR) ||
            archive_entry_symlink(entry) != NULL ||
            archive_entry_hardlink(entry) != NULL) {
            fprintf(stderr,
                    "Error: Entry non-regular (symlink/hardlink/special) "
                    "ditolak\n");
            success = 0;
            break;
        }

        if (ftype == AE_IFREG && archive_entry_size_is_set(entry)) {
            la_int64_t esize = archive_entry_size(entry);
            if (esize < 0 ||
                (unsigned long long)esize > INGEST_MAX_EXTRACT_FILE_BYTES) {
                fprintf(stderr, "Error: Ukuran file dalam archive melebihi batas\n");
                success = 0;
                break;
            }
            if ((unsigned long long)esize >
                INGEST_MAX_EXTRACT_TOTAL_BYTES - total_bytes) {
                fprintf(stderr,
                        "Error: Total ukuran ekstrak melebihi batas\n");
                success = 0;
                break;
            }
        }

        char full_path[1024];
        int len = snprintf(full_path, sizeof(full_path), "%s/%s", dest_dir,
                           currentFile);

        if (len < 0 || len >= (int)sizeof(full_path)) {
            fprintf(stderr, "Error: Path terlalu panjang (Truncated)\n");
            success = 0;
            break;
        }

        archive_entry_set_pathname(entry, full_path);
        archive_entry_set_perm(entry, archive_entry_perm(entry) & 0777);

        r = archive_write_header(ext, entry);
        if (r < ARCHIVE_OK) {
            fprintf(stderr, "Warning: %s\n", archive_error_string(ext));
            success = 0;
        } else if (ftype == AE_IFREG) {
            const void *buff;
            size_t size;
            la_int64_t offset;
            while (1) {
                r = archive_read_data_block(a, &buff, &size, &offset);
                if (r == ARCHIVE_EOF)
                    break;
                if (r < ARCHIVE_OK) {
                    fprintf(stderr, "Error write data: %s\n",
                            archive_error_string(a));
                    success = 0;
                    break;
                }
                if (offset < 0 ||
                    (unsigned long long)offset >
                        INGEST_MAX_EXTRACT_FILE_BYTES ||
                    (unsigned long long)size >
                        INGEST_MAX_EXTRACT_FILE_BYTES -
                            (unsigned long long)offset) {
                    fprintf(stderr,
                            "Error: Ukuran data file melebihi batas\n");
                    success = 0;
                    break;
                }
                if ((unsigned long long)size >
                    INGEST_MAX_EXTRACT_TOTAL_BYTES - total_bytes) {
                    fprintf(stderr,
                            "Error: Total ukuran ekstrak melebihi batas\n");
                    success = 0;
                    break;
                }
                total_bytes += (unsigned long long)size;

                la_ssize_t wr =
                    archive_write_data_block(ext, buff, size, offset);
                if (wr < ARCHIVE_OK) {
                    fprintf(stderr, "Error menulis data ekstrak: %s\n",
                            archive_error_string(ext));
                    success = 0;
                    break;
                }
            }
        }
        int fin_r = archive_write_finish_entry(ext);
        if (fin_r < ARCHIVE_OK) {
            fprintf(stderr, "Error menyelesaikan entry: %s\n",
                    archive_error_string(ext));
            success = 0;
        }
        if (!success)
            break;
    }

    archive_read_close(a);
    archive_read_free(a);
    archive_write_close(ext);
    archive_write_free(ext);

    return success;
}
