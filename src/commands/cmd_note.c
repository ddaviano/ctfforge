#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_note.h"
#include "../../include/storage.h"
#include "../../include/utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int resolve_chal_dir(const char *chal_path, char *out_dir, size_t sz) {
    struct stat st;
    if (lstat(chal_path, &st) != 0) {
        return 0;
    }
    if (S_ISDIR(st.st_mode)) {
        int n = snprintf(out_dir, sz, "%s", chal_path);
        return n >= 0 && (size_t)n < sz;
    }
    if (S_ISREG(st.st_mode)) {
        const char *slash = strrchr(chal_path, '/');
        if (slash && slash != chal_path) {
            size_t dlen = (size_t)(slash - chal_path);
            if (dlen >= sz) {
                return 0;
            }
            memcpy(out_dir, chal_path, dlen);
            out_dir[dlen] = '\0';
            return 1;
        }
        int n = snprintf(out_dir, sz, ".");
        return n >= 0 && (size_t)n < sz;
    }
    return 0;
}

static void append_notes_md(const char *target_dir, const char *text) {
    char notes_path[640];
    int nn = snprintf(notes_path, sizeof(notes_path), "%s/notes.md", target_dir);
    if (nn < 0 || (size_t)nn >= sizeof(notes_path)) {
        return;
    }

    struct stat st;
    if (lstat(notes_path, &st) == 0 && S_ISLNK(st.st_mode)) {
        return;
    }

    FILE *fp = fopen(notes_path, "a");
    if (!fp) {
        return;
    }

    time_t now = time(NULL);
    struct tm tm_now;
    char ts[32] = "note";
    if (localtime_r(&now, &tm_now) != NULL) {
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M", &tm_now);
    }

    fprintf(fp, "\n- **[%s]** ", ts);
    fprint_safe(fp, text);
    fputc('\n', fp);
    fclose(fp);
}

static int open_notes_in_editor(const Challenge *chal) {
    char target_dir[512];
    if (!resolve_chal_dir(chal->path, target_dir, sizeof(target_dir))) {
        fprintf(stderr, "Error: Direktori challenge tidak ditemukan di disk: ");
        fprint_safe(stderr, chal->path);
        fputc('\n', stderr);
        return 1;
    }

    char notes_path[640];
    int nn = snprintf(notes_path, sizeof(notes_path), "%s/notes.md", target_dir);
    if (nn < 0 || (size_t)nn >= sizeof(notes_path)) {
        fprintf(stderr, "Error: Path notes.md terlalu panjang.\n");
        return 1;
    }

    struct stat st;
    if (lstat(notes_path, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            fprintf(stderr, "Error: Menolak membuka symlink notes.md.\n");
            return 1;
        }
    } else {
        FILE *fp = fopen(notes_path, "w");
        if (!fp) {
            perror("Error: Gagal membuat notes.md");
            return 1;
        }
        fputs("# ", fp);
        fprint_safe(fp, chal->name);
        fputs("\n\n## Observations\n\n- \n", fp);
        fclose(fp);
    }

    const char *editor = getenv("VISUAL");
    if (!editor || editor[0] == '\0') {
        editor = getenv("EDITOR");
    }
    if (!editor || editor[0] == '\0') {
        editor = "vi";
    }
    if (has_control_chars(editor)) {
        fprintf(stderr, "Error: Variabel EDITOR tidak valid.\n");
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("Error: fork gagal");
        return 1;
    }
    if (pid == 0) {
        char *args[] = {(char *)editor, notes_path, NULL};
        execvp(editor, args);
        perror("Error: gagal menjalankan editor");
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("Error: waitpid gagal");
        return 1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}

int cmd_note(int argc, char *argv[]) {
    if (argc < 3 || strcmp(argv[2], "--help") == 0 ||
        strcmp(argv[2], "-h") == 0) {
        fprintf(stderr, "Usage: ctfforge note <id> [text...]\n");
        return 1;
    }

    unsigned int id = 0;
    if (!parse_positive_id(argv[2], &id)) {
        fprintf(stderr, "Usage: ctfforge note <id> [text...]\n");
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

    if (argc == 3) {
        int ed_rc = open_notes_in_editor(&chal);
        db_free_challenge(&chal);
        return ed_rc;
    }

    char *new_entry = join_keywords(argv + 3, argc - 3);
    if (!new_entry) {
        db_free_challenge(&chal);
        fprintf(stderr, "Error: Gagal mengalokasikan memori catatan.\n");
        return 1;
    }

    if (new_entry[0] == '\0' || has_control_chars(new_entry)) {
        free(new_entry);
        db_free_challenge(&chal);
        fprintf(stderr,
                "Error: Catatan tidak valid atau mengandung karakter kontrol.\n");
        return 1;
    }

    const char *old_notes = chal.notes ? chal.notes : "";
    size_t old_len = strlen(old_notes);
    size_t add_len = strlen(new_entry);
    size_t total_len = old_len + (old_len > 0 ? 1 : 0) + add_len + 1;

    char *combined = malloc(total_len);
    if (!combined) {
        free(new_entry);
        db_free_challenge(&chal);
        fprintf(stderr, "Error: Gagal mengalokasikan memori.\n");
        return 1;
    }

    if (old_len > 0) {
        snprintf(combined, total_len, "%s\n%s", old_notes, new_entry);
    } else {
        snprintf(combined, total_len, "%s", new_entry);
    }

    Challenge updated = chal;
    updated.notes = combined;
    int upd = db_update(&updated);

    char target_dir[512];
    if (upd == 1 && resolve_chal_dir(chal.path, target_dir, sizeof(target_dir))) {
        append_notes_md(target_dir, new_entry);
    }

    free(combined);
    free(new_entry);
    db_free_challenge(&chal);

    if (upd == 1) {
        printf("[OK] Catatan ditambahkan ke challenge #%u.\n", id);
        return 0;
    }
    fprintf(stderr, "Error: Gagal menyimpan catatan.\n");
    return 1;
}
