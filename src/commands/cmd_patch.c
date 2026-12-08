#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_patch.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int copy_binary_file(const char *src, const char *dst) {
    int in_fd = open(src, O_RDONLY | O_NOFOLLOW);
    if (in_fd < 0) {
        return 0;
    }

    struct stat st;
    if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(in_fd);
        return 0;
    }

    unlink(dst);
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0755);
    if (out_fd < 0) {
        close(in_fd);
        return 0;
    }

    char buf[8192];
    ssize_t nr;
    while ((nr = read(in_fd, buf, sizeof(buf))) > 0) {
        ssize_t total = 0;
        while (total < nr) {
            ssize_t nw = write(out_fd, buf + total, (size_t)(nr - total));
            if (nw < 0) {
                close(in_fd);
                close(out_fd);
                unlink(dst);
                return 0;
            }
            total += nw;
        }
    }

    close(in_fd);
    if (nr < 0 || close(out_fd) != 0) {
        unlink(dst);
        return 0;
    }
    return 1;
}

static void extract_dir_part(const char *path, char *out_dir, size_t sz) {
    const char *slash = strrchr(path, '/');
    if (slash && slash != path) {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sz) {
            dlen = sz - 1;
        }
        memcpy(out_dir, path, dlen);
        out_dir[dlen] = '\0';
    } else {
        snprintf(out_dir, sz, ".");
    }
}

static int run_patchelf(const char *ld_path, const char *rpath_dir,
                        const char *target_bin) {
    char *args[8];
    int idx = 0;
    args[idx++] = "patchelf";
    if (ld_path && ld_path[0] != '\0') {
        args[idx++] = "--set-interpreter";
        args[idx++] = (char *)ld_path;
    }
    if (rpath_dir && rpath_dir[0] != '\0') {
        args[idx++] = "--set-rpath";
        args[idx++] = (char *)rpath_dir;
    }
    args[idx++] = (char *)target_bin;
    args[idx] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        perror("Error: fork gagal");
        return 0;
    }
    if (pid == 0) {
        execvp("patchelf", args);
        if (errno == ENOENT) {
            ui_err("'patchelf' tidak ditemukan di PATH (install patchelf terlebih dahulu).");
        } else {
            perror("Error: gagal menjalankan patchelf");
        }
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("Error: waitpid gagal");
        return 0;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int cmd_patch(int argc, char *argv[]) {
    if (argc != 3 || strcmp(argv[2], "--help") == 0 ||
        strcmp(argv[2], "-h") == 0) {
        fprintf(stderr, "Usage: ctfforge patch <id>\n");
        return 1;
    }

    unsigned int id = 0;
    if (!parse_positive_id(argv[2], &id)) {
        fprintf(stderr, "Usage: ctfforge patch <id>\n");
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

    if (!chal.binary_path || chal.binary_path[0] == '\0') {
        ui_err("Challenge #%u tidak memiliki binary ELF untuk di-patch.", id);
        db_free_challenge(&chal);
        return 1;
    }

    char libc_path[512] = {0};
    char ld_path[512] = {0};
    elf_find_companions(chal.path, libc_path, sizeof(libc_path), ld_path,
                        sizeof(ld_path), NULL);

    if (libc_path[0] == '\0' && ld_path[0] == '\0') {
        ui_err("Tidak ditemukan file libc*.so* maupun ld-*.so* di direktori challenge.");
        db_free_challenge(&chal);
        return 1;
    }

    char src_bin[512];
    snprintf(src_bin, sizeof(src_bin), "%s", chal.binary_path);
    size_t blen = strlen(src_bin);
    if (blen > 8 && strcmp(src_bin + blen - 8, "_patched") == 0) {
        src_bin[blen - 8] = '\0';
        struct stat orig_st;
        if (lstat(src_bin, &orig_st) != 0 || !S_ISREG(orig_st.st_mode)) {
            snprintf(src_bin, sizeof(src_bin), "%s", chal.binary_path);
        }
    }

    char patched_bin[560];
    int pn;
    size_t slen = strlen(src_bin);
    if (slen > 8 && strcmp(src_bin + slen - 8, "_patched") == 0) {
        pn = snprintf(patched_bin, sizeof(patched_bin), "%s", src_bin);
    } else {
        pn = snprintf(patched_bin, sizeof(patched_bin), "%s_patched", src_bin);
    }

    if (pn < 0 || (size_t)pn >= sizeof(patched_bin)) {
        ui_err("Path biner hasil patch terlalu panjang.");
        db_free_challenge(&chal);
        return 1;
    }

    if (strcmp(src_bin, patched_bin) != 0) {
        if (!copy_binary_file(src_bin, patched_bin)) {
            ui_err("Gagal menyalin biner ke %s", patched_bin);
            db_free_challenge(&chal);
            return 1;
        }
    }

    elf_ensure_executable(patched_bin);
    if (ld_path[0] != '\0') {
        elf_ensure_executable(ld_path);
    }

    char real_ld[512] = {0};
    if (ld_path[0] != '\0') {
        if (!resolve_real_path(ld_path, real_ld, sizeof(real_ld))) {
            ui_err("Gagal menyelesaikan path absolut interpreter: %s", ld_path);
            if (strcmp(src_bin, patched_bin) != 0) {
                unlink(patched_bin);
            }
            db_free_challenge(&chal);
            return 1;
        }
    }

    char rpath_dir[512] = {0};
    if (libc_path[0] != '\0') {
        char raw_rpath[512] = {0};
        extract_dir_part(libc_path, raw_rpath, sizeof(raw_rpath));
        if (!resolve_real_path(raw_rpath, rpath_dir, sizeof(rpath_dir))) {
            ui_err("Gagal menyelesaikan path absolut RPATH: %s", raw_rpath);
            if (strcmp(src_bin, patched_bin) != 0) {
                unlink(patched_bin);
            }
            db_free_challenge(&chal);
            return 1;
        }
    }

    if (!run_patchelf(real_ld[0] != '\0' ? real_ld : NULL,
                      rpath_dir[0] != '\0' ? rpath_dir : NULL, patched_bin)) {
        if (strcmp(src_bin, patched_bin) != 0) {
            unlink(patched_bin);
        }
        db_free_challenge(&chal);
        return 1;
    }

    Challenge updated = chal;
    updated.binary_path = patched_bin;
    int upd = db_update(&updated);
    db_free_challenge(&chal);

    if (upd != 1) {
        ui_err("Biner berhasil di-patch, tetapi gagal memperbarui database.");
        return 1;
    }

    ui_ok("Binary berhasil di-patch -> %s", patched_bin);
    if (real_ld[0] != '\0') {
        ui_kv("Interp", real_ld, 4);
    }
    if (rpath_dir[0] != '\0') {
        ui_kv("RPATH", rpath_dir, 4);
    }
    return 0;
}
