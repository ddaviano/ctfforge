#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_run.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int is_regular_file(const char *path) {
    struct stat st;
    return (lstat(path, &st) == 0 && S_ISREG(st.st_mode));
}

static int run_child_in_dir(const char *dir, char *const exec_args[]) {
    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    if (pid < 0) {
        perror("Error: fork gagal");
        return 1;
    }

    if (pid == 0) {
        if (chdir(dir) != 0) {
            perror("Error: chdir ke direktori challenge gagal");
            _exit(127);
        }
        execvp(exec_args[0], exec_args);
        perror("Error: gagal menjalankan perintah");
        _exit(127);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            perror("Error: waitpid gagal");
            return 1;
        }
    }

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}

static int manage_docker_env(const char *target_dir, int bring_up) {
    char compose_yml[640];
    char compose_yaml[640];
    char dockerfile[640];

    snprintf(compose_yml, sizeof(compose_yml), "%s/docker-compose.yml", target_dir);
    snprintf(compose_yaml, sizeof(compose_yaml), "%s/compose.yaml", target_dir);
    snprintf(dockerfile, sizeof(dockerfile), "%s/Dockerfile", target_dir);

    if (is_regular_file(compose_yml) || is_regular_file(compose_yaml)) {
        if (bring_up) {
            ui_info("Menyalakan environment Docker Compose lokal...");
            char *up_args[] = {"docker", "compose", "up", "-d", "--build", NULL};
            return run_child_in_dir(target_dir, up_args);
        } else {
            ui_info("Mematikan environment Docker Compose lokal...");
            char *down_args[] = {"docker", "compose", "down", NULL};
            return run_child_in_dir(target_dir, down_args);
        }
    }

    if (is_regular_file(dockerfile)) {
        ui_warn("Ditemukan Dockerfile tanpa compose.yaml; jalankan container secara manual sesuai port soal.");
        return 0;
    }

    ui_err("Tidak ditemukan docker-compose.yml, compose.yaml, maupun Dockerfile di %s.",
           target_dir);
    return 1;
}

int cmd_run(int argc, char *argv[]) {
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;
    optind = 0;
    opterr = 0;

    int is_remote = 0;
    int is_gdb = 0;
    int is_docker_up = 0;
    int is_docker_down = 0;

    static const struct option options[] = {
        {"remote", no_argument, NULL, 'r'},
        {"gdb", no_argument, NULL, 'g'},
        {"docker", no_argument, NULL, 'd'},
        {"docker-down", no_argument, NULL, 'D'},
        {NULL, 0, NULL, 0}};

    int opt;
    while ((opt = getopt_long(sub_argc, sub_argv, "rgdD", options, NULL)) != -1) {
        if (opt == 'r') {
            is_remote = 1;
        } else if (opt == 'g') {
            is_gdb = 1;
        } else if (opt == 'd') {
            is_docker_up = 1;
        } else if (opt == 'D') {
            is_docker_down = 1;
        } else {
            fprintf(stderr,
                    "Usage: ctfforge run <id> [--remote|-r] [--gdb|-g] [--docker|-d] [--docker-down|-D]\n");
            return 1;
        }
    }

    if (is_remote && is_gdb) {
        ui_err("--remote dan --gdb tidak bisa digunakan bersamaan.");
        return 1;
    }

    if (is_docker_up && is_docker_down) {
        ui_err("--docker dan --docker-down tidak bisa digunakan bersamaan.");
        return 1;
    }

    unsigned int id = 0;
    if (optind >= sub_argc || optind + 1 != sub_argc ||
        !parse_positive_id(sub_argv[optind], &id)) {
        fprintf(stderr,
                "Usage: ctfforge run <id> [--remote|-r] [--gdb|-g] [--docker|-d] [--docker-down|-D]\n");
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
                ui_err("Path direktori terlalu panjang.");
                db_free_challenge(&chal);
                return 1;
            }
            memcpy(target_dir, chal.path, dlen);
            target_dir[dlen] = '\0';
        } else {
            snprintf(target_dir, sizeof(target_dir), ".");
        }
    } else {
        ui_err("Path challenge tidak valid.");
        db_free_challenge(&chal);
        return 1;
    }

    if (is_docker_down) {
        int drc = manage_docker_env(target_dir, 0);
        db_free_challenge(&chal);
        return drc;
    }

    if (is_docker_up) {
        int drc = manage_docker_env(target_dir, 1);
        if (drc != 0) {
            db_free_challenge(&chal);
            return drc;
        }
    }

    char solve_path[640];
    int sn = snprintf(solve_path, sizeof(solve_path), "%s/solve.py", target_dir);
    if (sn < 0 || (size_t)sn >= sizeof(solve_path) ||
        access(solve_path, F_OK) != 0) {
        ui_err("solve.py tidak ditemukan di %s (jalankan 'ctfforge template %u' terlebih dahulu).",
               target_dir, id);
        db_free_challenge(&chal);
        return 1;
    }

    ui_info("Menjalankan solve.py (%s) untuk '%s'...",
            is_remote ? "REMOTE" : (is_gdb ? "GDB" : "LOCAL"), chal.name);

    db_free_challenge(&chal);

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

    return run_child_in_dir(target_dir, exec_args);
}
