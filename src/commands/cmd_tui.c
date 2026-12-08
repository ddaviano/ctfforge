#define _POSIX_C_SOURCE 200809L
#include "../../include/cmd_tui.h"
#include "../../include/ctfforge.h"
#include "../../include/cmd_patch.h"
#include "../../include/cmd_run.h"
#include "../../include/cmd_template.h"
#include "../../include/cmd_writeup.h"
#include "../../include/elf_triage.h"
#include "../../include/storage.h"
#include "../../include/ui.h"
#include "../../include/utils.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static struct termios orig_termios;
static int raw_enabled = 0;
static volatile sig_atomic_t got_sigwinch = 0;
static volatile sig_atomic_t got_term_sig = 0;

static void tui_disable_raw(void) {
    if (raw_enabled) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig_termios);
        fputs("\033[?25h\033[0m\033[?1049l", stdout);
        fflush(stdout);
        raw_enabled = 0;
    }
}

static void handle_sigwinch(int sig) {
    (void)sig;
    got_sigwinch = 1;
}

static void handle_term_sig(int sig) {
    (void)sig;
    got_term_sig = 1;
}

static void tui_install_signals(void) {
    struct sigaction sa_winch;
    memset(&sa_winch, 0, sizeof(sa_winch));
    sa_winch.sa_handler = handle_sigwinch;
    sigemptyset(&sa_winch.sa_mask);
    sigaction(SIGWINCH, &sa_winch, NULL);

    struct sigaction sa_term;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = handle_term_sig;
    sigemptyset(&sa_term.sa_mask);
    sigaction(SIGTERM, &sa_term, NULL);
    sigaction(SIGHUP, &sa_term, NULL);
}

static int tui_enable_raw(void) {
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return 0;
    }
    if (tcgetattr(STDIN_FILENO, &orig_termios) == -1) {
        return 0;
    }
    struct termios raw = orig_termios;
    raw.c_iflag &= ~(unsigned int)(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_cflag |= (CS8);
    raw.c_lflag &= ~(unsigned int)(ECHO | ICANON | IEXTEN | ISIG);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == -1) {
        return 0;
    }
    raw_enabled = 1;
    fputs("\033[?1049h\033[?25l", stdout);
    fflush(stdout);
    return 1;
}

static void get_term_size(int *rows, int *cols) {
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 &&
        ws.ws_col > 0) {
        *rows = ws.ws_row;
        *cols = ws.ws_col;
    } else {
        *rows = 24;
        *cols = 90;
    }
}

/* Key codes: 1000 = Up, 1001 = Down, 27 = Esc, -2 = Resize/Signal */
static int tui_read_key(void) {
    unsigned char c = 0;
    ssize_t n;
    while ((n = read(STDIN_FILENO, &c, 1)) != 1) {
        if (got_term_sig) {
            return 'q';
        }
        if (got_sigwinch) {
            got_sigwinch = 0;
            return -2;
        }
        if (n < 0 && errno != EINTR) {
            return 'q';
        }
    }
    if (c == '\033') {
        unsigned char seq[2];
        struct termios t_nonblock;
        tcgetattr(STDIN_FILENO, &t_nonblock);
        t_nonblock.c_cc[VMIN] = 0;
        t_nonblock.c_cc[VTIME] = 1;
        tcsetattr(STDIN_FILENO, TCSANOW, &t_nonblock);

        ssize_t r1 = read(STDIN_FILENO, &seq[0], 1);
        ssize_t r2 = (r1 == 1) ? read(STDIN_FILENO, &seq[1], 1) : 0;

        t_nonblock.c_cc[VMIN] = 1;
        t_nonblock.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSANOW, &t_nonblock);

        if (r1 == 1 && r2 == 1 && seq[0] == '[') {
            if (seq[1] == 'A') return 1000;
            if (seq[1] == 'B') return 1001;
        }
        return 27;
    }
    return (int)c;
}

static void print_clipped(const char *s, int max_w) {
    if (!s || max_w <= 0) {
        return;
    }
    int printed = 0;
    for (const unsigned char *p = (const unsigned char *)s;
         *p != '\0' && printed < max_w; p++) {
        if (*p == '\n' || *p == '\r' || *p == '\t') {
            putchar(' ');
            printed++;
        } else if (*p >= 32 && *p != 127) {
            putchar(*p);
            printed++;
        }
    }
}

static void resolve_notes_file(const Challenge *c, char *out, size_t out_sz) {
    struct stat st;
    if (c->path && lstat(c->path, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(out, out_sz, "%s/notes.md", c->path);
    } else {
        snprintf(out, out_sz, "notes_%u.md", c->id);
    }
}

static void read_notes_preview(const Challenge *c, char *buf, size_t buf_sz) {
    buf[0] = '\0';
    char notes_path[640];
    resolve_notes_file(c, notes_path, sizeof(notes_path));
    FILE *fp = fopen(notes_path, "r");
    if (fp) {
        size_t nr = fread(buf, 1, buf_sz - 1, fp);
        buf[nr] = '\0';
        fclose(fp);
        return;
    }
    if (c->notes && c->notes[0] != '\0') {
        snprintf(buf, buf_sz, "%s", c->notes);
    }
}

static int run_subcommand_quiet(int (*fn)(int, char **), int sub_argc,
                                char **sub_argv) {
    int devnull = open("/dev/null", O_WRONLY);
    int saved_out = dup(STDOUT_FILENO);
    int saved_err = dup(STDERR_FILENO);

    if (devnull >= 0 && saved_out >= 0 && saved_err >= 0) {
        fflush(stdout);
        fflush(stderr);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
    }

    optind = 1;
    int rc = fn(sub_argc, sub_argv);

    if (devnull >= 0 && saved_out >= 0 && saved_err >= 0) {
        fflush(stdout);
        fflush(stderr);
        dup2(saved_out, STDOUT_FILENO);
        dup2(saved_err, STDERR_FILENO);
    }
    if (saved_out >= 0) close(saved_out);
    if (saved_err >= 0) close(saved_err);
    if (devnull >= 0) close(devnull);
    return rc;
}

static void run_subcommand_paused(int (*fn)(int, char **), int sub_argc,
                                  char **sub_argv) {
    tui_disable_raw();
    fputs("\033[0m\033[2J\033[H", stdout);
    fflush(stdout);

    optind = 1;
    int rc = fn(sub_argc, sub_argv);
    fflush(stdout);
    fflush(stderr);

    printf("\n\033[2m[Exit: %d] Tekan tombol apa saja untuk kembali ke TUI...\033[0m",
           rc);
    fflush(stdout);
    if (tui_enable_raw()) {
        (void)tui_read_key();
    }
}

static int launch_editor_safe(const char *editor, const char *filepath) {
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        execlp(editor, editor, filepath, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static void render_tui(const Challenge *items, int count, int sel,
                       int filter_mode, const char *status_msg) {
    int rows = 24, cols = 90;
    get_term_size(&rows, &cols);

    const char *filter_labels[] = {"ALL", "TODO", "WIP", "SOLVED"};
    int left_w = cols / 2;
    if (left_w < 34) left_w = 34;
    if (left_w > cols - 20) left_w = cols / 2;
    int right_w = cols - left_w - 3;

    fputs("\033[H\033[2J", stdout);

    /* Top header */
    printf("\033[1;36m ctfforge TUI\033[0m  \033[2m| Filter: \033[0m\033[1;33m%s\033[0m  \033[2m(%d challenges)\033[0m\r\n",
           filter_labels[filter_mode], count);
    for (int i = 0; i < cols; i++) putchar('-');
    fputs("\r\n", stdout);

    int body_rows = rows - 4;
    if (body_rows < 6) body_rows = 6;

    int scroll = 0;
    if (sel >= body_rows) {
        scroll = sel - body_rows + 1;
    }

    /* Prepare right pane lines for selected challenge */
    char rlines[32][256];
    int rcount = 0;
    memset(rlines, 0, sizeof(rlines));

    if (count > 0 && sel >= 0 && sel < count) {
        const Challenge *c = &items[sel];
        snprintf(rlines[rcount++], sizeof(rlines[0]),
                 "[#%u] %.240s", c->id, c->name);
        snprintf(rlines[rcount++], sizeof(rlines[0]),
                 "Event   : %.180s (%u) | Cat: %s",
                 c->event, c->year, category_to_str(c->category));
        snprintf(rlines[rcount++], sizeof(rlines[0]),
                 "Status  : %s", status_to_str(c->status));
        if (c->remote && c->remote[0] != '\0') {
            snprintf(rlines[rcount++], sizeof(rlines[0]),
                     "Remote  : %.240s", c->remote);
        }
        snprintf(rlines[rcount++], sizeof(rlines[0]),
                 "Path    : %.240s", c->path);
        if (c->elf_summary && c->elf_summary[0] != '\0') {
            snprintf(rlines[rcount++], sizeof(rlines[0]),
                     "Checksec: %.240s", c->elf_summary);
        }

        const char *bin = (c->binary_path && c->binary_path[0] != '\0')
                              ? c->binary_path
                              : c->path;
        ElfGadgetReport grep;
        if (elf_scan_gadgets(bin, &grep) &&
            (grep.gadget_count > 0 || grep.string_count > 0)) {
            snprintf(rlines[rcount++], sizeof(rlines[0]), "--- Quick Gadgets ---");
            size_t max_g = grep.gadget_count < 4 ? grep.gadget_count : 4;
            for (size_t g = 0; g < max_g && rcount < 28; g++) {
                snprintf(rlines[rcount++], sizeof(rlines[0]),
                         "  0x%llx : %.220s", grep.gadgets[g].vaddr,
                         grep.gadgets[g].disasm);
            }
            size_t max_s = grep.string_count < 3 ? grep.string_count : 3;
            for (size_t s = 0; s < max_s && rcount < 28; s++) {
                snprintf(rlines[rcount++], sizeof(rlines[0]),
                         "  0x%llx : \"%.220s\"", grep.strings[s].vaddr,
                         grep.strings[s].value);
            }
        }

        char notes_buf[1024];
        read_notes_preview(c, notes_buf, sizeof(notes_buf));
        if (notes_buf[0] != '\0' && rcount < 30) {
            snprintf(rlines[rcount++], sizeof(rlines[0]), "--- Notes ---");
            char *saveptr = NULL;
            char *line = strtok_r(notes_buf, "\n", &saveptr);
            while (line && rcount < 31) {
                snprintf(rlines[rcount++], sizeof(rlines[0]), "  %.240s", line);
                line = strtok_r(NULL, "\n", &saveptr);
            }
        }
    } else {
        snprintf(rlines[rcount++], sizeof(rlines[0]),
                 "Tidak ada challenge pada filter ini.");
    }

    for (int r = 0; r < body_rows; r++) {
        int idx = scroll + r;
        if (idx < count) {
            const Challenge *c = &items[idx];
            const char *st_str = status_to_str(c->status);
            const char *icon = (strcmp(st_str, "solved") == 0) ? "+"
                               : (strcmp(st_str, "wip") == 0)  ? "~"
                                                               : "o";
            char row_buf[256];
            snprintf(row_buf, sizeof(row_buf), " %s #%-3u %-18.18s [%s]",
                     icon, c->id, c->name, category_to_str(c->category));
            if (idx == sel) {
                fputs("\033[7m", stdout);
            }
            print_clipped(row_buf, left_w);
            int len = (int)strlen(row_buf);
            for (int pad = len; pad < left_w; pad++) putchar(' ');
            if (idx == sel) {
                fputs("\033[0m", stdout);
            }
        } else {
            for (int pad = 0; pad < left_w; pad++) putchar(' ');
        }

        fputs(" | ", stdout);
        if (r < rcount && right_w > 0) {
            print_clipped(rlines[r], right_w);
        }
        fputs("\r\n", stdout);
    }

    for (int i = 0; i < cols; i++) putchar('-');
    fputs("\r\n", stdout);
    if (status_msg && status_msg[0] != '\0') {
        printf("\033[1;32m ");
        print_clipped(status_msg, cols - 2);
        fputs("\033[0m", stdout);
    } else {
        const char *footer =
            " [j/k] Nav  [f] Filter  [t] Template  [p] Patch  [r] Run  [n] Note  [w] Writeup  [q] Quit";
        fputs("\033[2m", stdout);
        print_clipped(footer, cols - 1);
        fputs("\033[0m", stdout);
    }
    fflush(stdout);
}

int cmd_tui(int argc, char *argv[]) {
    if (argc > 2) {
        fprintf(stderr, "Usage: ctfforge tui\n");
        return 1;
    }
    (void)argv;

    if (!tui_enable_raw()) {
        ui_err("ctfforge tui membutuhkan terminal interaktif (TTY).");
        return 1;
    }
    atexit(tui_disable_raw);
    tui_install_signals();

    int filter_mode = 0; /* 0=ALL, 1=TODO, 2=WIP, 3=SOLVED */
    int sel = 0;
    char status_msg[256] = {0};

    for (;;) {
        if (got_term_sig) {
            break;
        }

        Challenge *all = NULL;
        int total = db_get_all(&all);
        if (total < 0) {
            tui_disable_raw();
            ui_err("Gagal membaca database.");
            return 1;
        }

        Challenge *filtered =
            calloc((size_t)(total > 0 ? total : 1), sizeof(Challenge));
        if (!filtered) {
            db_free_all(all, total);
            tui_disable_raw();
            ui_err("Alokasi memori gagal.");
            return 1;
        }

        int fcount = 0;
        for (int i = 0; i < total; i++) {
            const char *st_str = status_to_str(all[i].status);
            int match = 0;
            if (filter_mode == 0) match = 1;
            else if (filter_mode == 1 && strcmp(st_str, "todo") == 0) match = 1;
            else if (filter_mode == 2 && strcmp(st_str, "wip") == 0) match = 1;
            else if (filter_mode == 3 && strcmp(st_str, "solved") == 0) match = 1;
            if (match) {
                filtered[fcount++] = all[i];
            }
        }

        if (sel >= fcount) sel = fcount > 0 ? fcount - 1 : 0;
        if (sel < 0) sel = 0;

        render_tui(filtered, fcount, sel, filter_mode, status_msg);
        status_msg[0] = '\0';

        int key = tui_read_key();
        if (key == -2) {
            /* SIGWINCH resize: re-render cleanly */
        } else if (key == 'q' || key == 'Q' || key == 27) {
            free(filtered);
            db_free_all(all, total);
            break;
        } else if (key == 'j' || key == 'J' || key == 1001) {
            if (fcount > 0 && sel + 1 < fcount) sel++;
        } else if (key == 'k' || key == 'K' || key == 1000) {
            if (fcount > 0 && sel > 0) sel--;
        } else if (key == 'f' || key == 'F') {
            filter_mode = (filter_mode + 1) % 4;
            sel = 0;
        } else if (fcount > 0) {
            char id_str[32];
            snprintf(id_str, sizeof(id_str), "%u", filtered[sel].id);

            if (key == 't' || key == 'T') {
                char *args[] = {"ctfforge", "template", id_str};
                run_subcommand_paused(cmd_template, 3, args);
            } else if (key == 'p' || key == 'P') {
                char *args[] = {"ctfforge", "patch", id_str};
                run_subcommand_paused(cmd_patch, 3, args);
            } else if (key == 'r' || key == 'R') {
                char *args[] = {"ctfforge", "run", id_str};
                run_subcommand_paused(cmd_run, 3, args);
            } else if (key == 'd' || key == 'D') {
                char *args[] = {"ctfforge", "run", id_str, "--docker"};
                run_subcommand_paused(cmd_run, 4, args);
            } else if (key == 'n' || key == 'N') {
                char notes_file[640];
                resolve_notes_file(&filtered[sel], notes_file,
                                   sizeof(notes_file));
                const char *ed = getenv("EDITOR");
                if (!ed || ed[0] == '\0') {
                    ed = (access("/usr/bin/nvim", X_OK) == 0) ? "nvim" : "vi";
                }
                tui_disable_raw();
                int ed_rc = launch_editor_safe(ed, notes_file);
                (void)tui_enable_raw();
                if (ed_rc == 0) {
                    snprintf(status_msg, sizeof(status_msg),
                             "Notes disimpan: %.200s", notes_file);
                } else {
                    snprintf(status_msg, sizeof(status_msg),
                             "Editor keluar tanpa menyimpan (%s)", ed);
                }
            } else if (key == 'w' || key == 'W') {
                char wu_out[640];
                struct stat st;
                if (filtered[sel].path &&
                    lstat(filtered[sel].path, &st) == 0 &&
                    S_ISDIR(st.st_mode)) {
                    snprintf(wu_out, sizeof(wu_out), "%s/writeup.md",
                             filtered[sel].path);
                } else {
                    snprintf(wu_out, sizeof(wu_out), "writeup_%u.md",
                             filtered[sel].id);
                }
                char *args[] = {"ctfforge", "writeup", "-o", wu_out, "--force",
                                id_str};
                int wrc = run_subcommand_quiet(cmd_writeup, 6, args);
                if (wrc == 0) {
                    snprintf(status_msg, sizeof(status_msg),
                             "Writeup Jekyll dibuat: %.200s", wu_out);
                } else {
                    snprintf(status_msg, sizeof(status_msg),
                             "Gagal membuat writeup (rc=%d)", wrc);
                }
            }
        }

        free(filtered);
        db_free_all(all, total);
    }

    tui_disable_raw();
    return 0;
}
