#define _DEFAULT_SOURCE
#include "../../include/cmd_delete.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static int has_safe_components(const char *path, size_t root_len) {
    char prefix[1024];
    size_t len = strlen(path);
    if (len >= sizeof(prefix) || root_len + 1 >= len) {
        return 0;
    }
    memcpy(prefix, path, len + 1);

    char *part = prefix + root_len + 1;
    while (part) {
        char *slash = strchr(part, '/');
        if (slash) {
            *slash = '\0';
        }
        if (part[0] == '\0' || strcmp(part, ".") == 0 ||
            strcmp(part, "..") == 0) {
            return 0;
        }
        struct stat st;
        if (lstat(prefix, &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                return 0;
            }
        } else if (errno != ENOENT) {
            return 0;
        }
        if (slash) {
            *slash = '/';
        }
        part = slash ? slash + 1 : NULL;
    }
    return 1;
}

static int is_safe_purge_path(const char *path) {
    if (!path || path[0] != '/' || strstr(path, "..") != NULL ||
        strchr(path, '\\') != NULL || has_control_chars(path)) {
        return 0;
    }

    struct stat root_st;
    if (lstat("challenges", &root_st) != 0 || S_ISLNK(root_st.st_mode) ||
        !S_ISDIR(root_st.st_mode)) {
        return 0;
    }

    char real_root[512] = {0};
    if (!resolve_real_path("challenges", real_root, sizeof(real_root))) {
        return 0;
    }

    size_t rlen = strlen(real_root);
    if (strncmp(path, real_root, rlen) != 0 || path[rlen] != '/') {
        return 0;
    }

    const char *sub = path + rlen + 1;
    if (sub[0] == '\0' || strcmp(sub, ".") == 0 || strcmp(sub, "..") == 0) {
        return 0;
    }

    return has_safe_components(path, rlen);
}

int cmd_delete(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    int purge = 0;
    static const struct option options[] = {
        {"purge", no_argument, NULL, 1000}, {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "", options, NULL)) != -1) {
        if (opt == 1000) {
            purge = 1;
        } else {
            fprintf(stderr, "Usage: ctfforge delete <id> [--purge]\n");
            return 1;
        }
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr, "Usage: ctfforge delete <id> [--purge]\n");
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

    if (purge) {
        if (!chal.path || chal.path[0] != '/') {
            ui_err("--purge ditolak untuk entri lama dengan path relatif. "
                   "Perbarui path terlebih dahulu lewat: ctfforge edit %u -p <path>",
                   id);
            db_free_challenge(&chal);
            return 1;
        }
        if (!is_safe_purge_path(chal.path)) {
            ui_err("--purge ditolak karena path berada di luar challenges/ atau tidak aman.");
            db_free_challenge(&chal);
            return 1;
        }
    }

    int del = db_delete(id);
    if (del != 1) {
        db_free_challenge(&chal);
        ui_err("Gagal menghapus challenge dari database.");
        return 1;
    }

    if (purge) {
        if (remove_dir_recursive(chal.path) != 0) {
            ui_warn("Data DB dihapus, tetapi gagal menghapus file di disk.");
            db_free_challenge(&chal);
            return 1;
        }
    }

    ui_ok("Challenge #%u '%s' dihapus%s.", id, chal.name,
          purge ? " (termasuk file lokal)" : "");
    db_free_challenge(&chal);
    return 0;
}
