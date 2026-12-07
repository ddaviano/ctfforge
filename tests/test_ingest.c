#define _POSIX_C_SOURCE 200809L
#include "../include/ingest.h"
#include <archive.h>
#include <archive_entry.h>
#include <assert.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) {
        return;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) {
            continue;
        }
        char child[1024];
        snprintf(child, sizeof(child), "%s/%s", path, e->d_name);
        rm_rf(child);
    }
    closedir(d);
    rmdir(path);
}

static void write_tar_single_entry(const char *tar_path, const char *entry_name,
                                   mode_t filetype, mode_t perm,
                                   const char *link_target, const char *data,
                                   size_t data_len, int is_hardlink) {
    struct archive *a = archive_write_new();
    assert(a != NULL);
    assert(archive_write_set_format_ustar(a) == ARCHIVE_OK);
    assert(archive_write_open_filename(a, tar_path) == ARCHIVE_OK);

    struct archive_entry *entry = archive_entry_new();
    assert(entry != NULL);
    archive_entry_set_pathname(entry, entry_name);
    archive_entry_set_filetype(entry, filetype);
    archive_entry_set_perm(entry, perm);
    if (is_hardlink) {
        archive_entry_set_hardlink(entry, link_target);
        archive_entry_set_size(entry, 0);
    } else if (filetype == AE_IFLNK) {
        archive_entry_set_symlink(entry, link_target);
        archive_entry_set_size(entry, 0);
    } else if (filetype == AE_IFREG) {
        archive_entry_set_size(entry, (la_int64_t)data_len);
    } else {
        archive_entry_set_size(entry, 0);
    }

    assert(archive_write_header(a, entry) == ARCHIVE_OK);
    if (filetype == AE_IFREG && !is_hardlink && data_len > 0) {
        assert(archive_write_data(a, data, data_len) == (la_ssize_t)data_len);
    }
    archive_entry_free(entry);
    assert(archive_write_close(a) == ARCHIVE_OK);
    assert(archive_write_free(a) == ARCHIVE_OK);
}

static void test_url_filename_extraction(void) {
    char out[64];

    get_filename_from_url("https://example.com/files/chall.zip", out,
                          sizeof(out));
    assert(strcmp(out, "chall.zip") == 0);

    get_filename_from_url(
        "https://example.com/chall.tar.gz?dl=1&next=/evil/other#frag", out,
        sizeof(out));
    assert(strcmp(out, "chall.tar.gz") == 0);

    get_filename_from_url("https://example.com/", out, sizeof(out));
    assert(strcmp(out, "downloaded_file") == 0);

    get_filename_from_url("https://example.com?next=/foo/bar.zip", out,
                          sizeof(out));
    assert(strcmp(out, "downloaded_file") == 0);

    get_filename_from_url(NULL, out, sizeof(out));
    assert(strcmp(out, "downloaded_file") == 0);

    /* Guard against max_len == 0 underflow */
    get_filename_from_url("https://example.com/a.zip", out, 0);
    get_filename_from_url("https://example.com/a.zip", NULL, sizeof(out));
}

static void test_extract_valid_and_suid_mask(const char *tmp_root) {
    char tar_path[512];
    char dest_dir[512];
    snprintf(tar_path, sizeof(tar_path), "%s/valid.tar", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_valid", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);

    const char *payload = "CTF{test_payload}";
    write_tar_single_entry(tar_path, "bin/chall", AE_IFREG, 04755, NULL,
                           payload, strlen(payload), 0);

    assert(extract_archive(tar_path, dest_dir) == 1);

    char extracted[1024];
    snprintf(extracted, sizeof(extracted), "%s/bin/chall", dest_dir);
    struct stat st;
    assert(lstat(extracted, &st) == 0);
    assert(S_ISREG(st.st_mode));
    assert((st.st_mode & S_ISUID) == 0);
    assert((st.st_mode & S_ISGID) == 0);
}

static void test_extract_rejects_unsafe_entries(const char *tmp_root) {
    char tar_path[512];
    char dest_dir[512];

    /* 1. Zip slip (..) */
    snprintf(tar_path, sizeof(tar_path), "%s/slip.tar", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_slip", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);
    write_tar_single_entry(tar_path, "../escape.txt", AE_IFREG, 0644, NULL,
                           "x", 1, 0);
    assert(extract_archive(tar_path, dest_dir) == 0);

    /* 2. Absolute path */
    snprintf(tar_path, sizeof(tar_path), "%s/abs.tar", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_abs", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);
    write_tar_single_entry(tar_path, "/tmp/evil_abs.txt", AE_IFREG, 0644, NULL,
                           "x", 1, 0);
    assert(extract_archive(tar_path, dest_dir) == 0);

    /* 3. Symlink */
    snprintf(tar_path, sizeof(tar_path), "%s/sym.tar", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_sym", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);
    write_tar_single_entry(tar_path, "leak", AE_IFLNK, 0777, "/etc/passwd",
                           NULL, 0, 0);
    assert(extract_archive(tar_path, dest_dir) == 0);

    /* 4. Hardlink */
    snprintf(tar_path, sizeof(tar_path), "%s/hard.tar", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_hard", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);
    write_tar_single_entry(tar_path, "hard", AE_IFREG, 0644, "/etc/passwd",
                           NULL, 0, 1);
    assert(extract_archive(tar_path, dest_dir) == 0);

    /* 5. FIFO special file */
    snprintf(tar_path, sizeof(tar_path), "%s/fifo.tar", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_fifo", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);
    write_tar_single_entry(tar_path, "pipe", AE_IFIFO, 0644, NULL, NULL, 0, 0);
    assert(extract_archive(tar_path, dest_dir) == 0);
}

static void test_extract_rejects_entry_limit(const char *tmp_root) {
    char tar_path[512];
    char dest_dir[512];
    snprintf(tar_path, sizeof(tar_path), "%s/many.tar", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_many", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);

    struct archive *a = archive_write_new();
    assert(a != NULL);
    assert(archive_write_set_format_ustar(a) == ARCHIVE_OK);
    assert(archive_write_open_filename(a, tar_path) == ARCHIVE_OK);

    for (int i = 0; i < INGEST_MAX_EXTRACT_ENTRIES + 1; i++) {
        char name[64];
        snprintf(name, sizeof(name), "f_%04d", i);
        struct archive_entry *entry = archive_entry_new();
        assert(entry != NULL);
        archive_entry_set_pathname(entry, name);
        archive_entry_set_filetype(entry, AE_IFREG);
        archive_entry_set_perm(entry, 0644);
        archive_entry_set_size(entry, 0);
        assert(archive_write_header(a, entry) == ARCHIVE_OK);
        archive_entry_free(entry);
    }

    assert(archive_write_close(a) == ARCHIVE_OK);
    assert(archive_write_free(a) == ARCHIVE_OK);

    assert(extract_archive(tar_path, dest_dir) == 0);
}

static void test_extract_rejects_bomb_size(const char *tmp_root) {
    char tgz_path[512];
    char dest_dir[512];
    snprintf(tgz_path, sizeof(tgz_path), "%s/bomb.tar.gz", tmp_root);
    snprintf(dest_dir, sizeof(dest_dir), "%s/out_bomb", tmp_root);
    assert(mkdir(dest_dir, 0750) == 0);

    size_t oversized = (size_t)INGEST_MAX_EXTRACT_FILE_BYTES + 1024;
    struct archive *a = archive_write_new();
    assert(a != NULL);
    assert(archive_write_add_filter_gzip(a) == ARCHIVE_OK);
    assert(archive_write_set_format_ustar(a) == ARCHIVE_OK);
    assert(archive_write_open_filename(a, tgz_path) == ARCHIVE_OK);

    struct archive_entry *entry = archive_entry_new();
    assert(entry != NULL);
    archive_entry_set_pathname(entry, "huge.bin");
    archive_entry_set_filetype(entry, AE_IFREG);
    archive_entry_set_perm(entry, 0644);
    archive_entry_set_size(entry, (la_int64_t)oversized);
    assert(archive_write_header(a, entry) == ARCHIVE_OK);

    static char zeros[65536];
    size_t rem = oversized;
    while (rem > 0) {
        size_t chunk = (rem < sizeof(zeros)) ? rem : sizeof(zeros);
        assert(archive_write_data(a, zeros, chunk) == (la_ssize_t)chunk);
        rem -= chunk;
    }

    archive_entry_free(entry);
    assert(archive_write_close(a) == ARCHIVE_OK);
    assert(archive_write_free(a) == ARCHIVE_OK);

    assert(extract_archive(tgz_path, dest_dir) == 0);
}

int main(void) {
    test_url_filename_extraction();

    char tmp_tmpl[] = "/tmp/cfingestXXXXXX";
    char *tmp_root = mkdtemp(tmp_tmpl);
    assert(tmp_root != NULL);

    test_extract_valid_and_suid_mask(tmp_root);
    test_extract_rejects_unsafe_entries(tmp_root);
    test_extract_rejects_entry_limit(tmp_root);
    test_extract_rejects_bomb_size(tmp_root);

    rm_rf(tmp_root);
    printf("Test ingest... PASSED\n");
    return 0;
}
