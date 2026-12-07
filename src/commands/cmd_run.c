#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_run.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int cmd_run(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    int is_remote = 0;
    int is_gdb = 0;
    static const struct option options[] = {
        {"remote", no_argument, NULL, 'r'},
        {"gdb", no_argument, NULL, 'g'},
        {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "rg", options, NULL)) != -1) {
        if (opt == 'r') {
            is_remote = 1;
        } else if (opt == 'g') {
            is_gdb = 1;
        } else {
            fprintf(stderr,
                    "Usage: ctfforge run <id> [--remote|-r] [--gdb|-g]\n");
            return 1;
        }
    }

    if (is_remote && is_gdb) {
        fprintf(stderr,
                "Error: --remote dan --gdb tidak bisa digunakan bersamaan.\n");
        return 1;
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr,
                "Usage: ctfforge run <id> [--remote|-r] [--gdb|-g]\n");
        return 1;
    }

    Challenge chal;
    int rc = db_get_by_id(id, &chal);
    if (rc < 0) {
        fprintf(stderr, "Error: Gagal membaca database.\n");
        return 1;
    }
    if (rc == 0) {
        fprintf(stderr, "Challenge dengan ID %u tidak ditemukan.\n", id);
        return 1;
    }

    struct stat st;
    if (lstat(chal.path, &st) != 0) {
        fprintf(stderr, "Error: Path challenge tidak ditemukan di disk: ");
        fprint_safe(stderr, chal.path);
        fputc('\n', stderr);
        db_free_challenge(&chal);
        return 1;
    }

    char target_dir[512] = {0};
    if (S_ISDIR(st.st_mode)) {
        snprintf(target_dir, sizeof(target_dir), "%s", chal.path);
    } else if (S_ISREG(st.st_mode)) {
        const char *slash = strrchr(chal.path, '/');
        if (slash && slash != chal.path) {
            size_t dlen = (size_t)(slash - chal.path);
            if (dlen >= sizeof(target_dir)) {
                fprintf(stderr, "Error: Path direktori terlalu panjang.\n");
                db_free_challenge(&chal);
                return 1;
            }
            memcpy(target_dir, chal.path, dlen);
            target_dir[dlen] = '\0';
        } else {
            snprintf(target_dir, sizeof(target_dir), ".");
        }
    } else {
        fprintf(stderr, "Error: Path challenge tidak valid.\n");
        db_free_challenge(&chal);
        return 1;
    }

    char solve_path[640];
    int sn = snprintf(solve_path, sizeof(solve_path), "%s/solve.py", target_dir);
    if (sn < 0 || (size_t)sn >= sizeof(solve_path) ||
        access(solve_path, F_OK) != 0) {
        fprintf(stderr,
                "Error: solve.py tidak ditemukan di %s (jalankan 'ctfforge "
                "template %u' terlebih dahulu).\n",
                target_dir, id);
        db_free_challenge(&chal);
        return 1;
    }

    printf("[*] Menjalankan solve.py (%s) untuk '%s'...\n",
           is_remote ? "REMOTE" : (is_gdb ? "GDB" : "LOCAL"), chal.name);
    fflush(stdout);

    db_free_challenge(&chal);

    pid_t pid = fork();
    if (pid < 0) {
        perror("Error: fork gagal");
        return 1;
    }

    if (pid == 0) {
        if (chdir(target_dir) != 0) {
            perror("Error: chdir ke direktori challenge gagal");
            _exit(127);
        }

        char *exec_args[4];
        exec_args[0] = "python3";
        exec_args[1] = "solve.py";
        if (is_remote) {
            exec_args[2] = "REMOTE";
            exec_args[3] = NULL;
        } else if (is_gdb) {
            exec_args[2] = "GDB";
            exec_args[3] = NULL;
        } else {
            exec_args[2] = NULL;
        }

        execvp("python3", exec_args);
        perror("Error: gagal menjalankan python3");
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("Error: waitpid gagal");
        return 1;
    }

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}
