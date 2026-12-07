#define _POSIX_C_SOURCE 200809L
#include "../include/ui.h"
#include "../include/utils.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define C_RESET  "\033[0m"
#define C_BOLD   "\033[1m"
#define C_DIM    "\033[2m"
#define C_ACCENT "\033[38;2;247;168;184m" /* #F7A8B8 soft sakura accent */
#define C_GREEN  "\033[32m"
#define C_YELLOW "\033[33m"
#define C_RED    "\033[31m"

int ui_use_color(void) {
    const char *no_color = getenv("NO_COLOR");
    if (no_color && no_color[0] != '\0') {
        return 0;
    }
    return isatty(STDOUT_FILENO) ? 1 : 0;
}

static int ui_use_stderr_color(void) {
    const char *no_color = getenv("NO_COLOR");
    if (no_color && no_color[0] != '\0') {
        return 0;
    }
    return isatty(STDERR_FILENO) ? 1 : 0;
}

static size_t visible_ascii_len(const char *str) {
    if (!str) {
        return 0;
    }
    size_t len = 0;
    for (size_t i = 0; str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c >= 32 && c <= 126) {
            len++;
        }
    }
    return len;
}

static const char *tone_seq(int tone) {
    switch (tone) {
    case 1: return C_GREEN;
    case 2: return C_YELLOW;
    case 3: return C_RED;
    case 4: return C_ACCENT;
    case 5: return C_DIM;
    default: return "";
    }
}

void ui_header(const char *title, const char *meta) {
    int color = ui_use_color();
    if (color) {
        printf("\n  " C_BOLD C_ACCENT);
        print_safe(title);
        fputs(C_RESET, stdout);
        if (meta && meta[0] != '\0') {
            printf("  " C_DIM "·  ");
            print_safe(meta);
            fputs(C_RESET, stdout);
        }
        puts("\n");
    } else {
        print_safe(title);
        if (meta && meta[0] != '\0') {
            printf(" - ");
            print_safe(meta);
        }
        putchar('\n');
    }
}

void ui_section(const char *title) {
    int color = ui_use_color();
    if (color) {
        printf("\n  " C_BOLD);
        print_safe(title);
        puts(C_RESET);
    } else {
        putchar('\n');
        print_safe(title);
        putchar('\n');
    }
}

void ui_kv(const char *key, const char *val, int tone) {
    int color = ui_use_color();
    if (color) {
        printf("  " C_DIM "%-9s" C_RESET " ", key);
        if (tone > 0) {
            fputs(tone_seq(tone), stdout);
        }
        print_safe(val);
        if (tone > 0) {
            fputs(C_RESET, stdout);
        }
        putchar('\n');
    } else {
        printf("%-9s : ", key);
        print_safe(val);
        putchar('\n');
    }
}

void ui_kv_pair(const char *k1, const char *v1, int t1,
                const char *k2, const char *v2, int t2) {
    int color = ui_use_color();
    if (color) {
        printf("  " C_DIM "%-9s" C_RESET " ", k1);
        if (t1 > 0) {
            fputs(tone_seq(t1), stdout);
        }
        print_safe(v1);
        if (t1 > 0) {
            fputs(C_RESET, stdout);
        }

        size_t len = visible_ascii_len(v1);
        size_t pad = (len < 18) ? (18 - len) : 2;
        for (size_t i = 0; i < pad; i++) {
            putchar(' ');
        }

        printf(C_DIM "%-8s" C_RESET " ", k2);
        if (t2 > 0) {
            fputs(tone_seq(t2), stdout);
        }
        print_safe(v2);
        if (t2 > 0) {
            fputs(C_RESET, stdout);
        }
        putchar('\n');
    } else {
        printf("%-9s : ", k1);
        print_safe(v1);
        putchar('\n');
        printf("%-9s : ", k2);
        print_safe(v2);
        putchar('\n');
    }
}

void ui_status_pill(ChallengeStatus status) {
    int color = ui_use_color();
    switch (status) {
    case STATUS_SOLVED:
        if (color) {
            printf(C_GREEN "●" C_RESET " solved");
        } else {
            printf("[solved]");
        }
        break;
    case STATUS_IN_PROGRESS:
        if (color) {
            printf(C_YELLOW "◐" C_RESET " wip   ");
        } else {
            printf("[wip]   ");
        }
        break;
    case STATUS_TODO:
    default:
        if (color) {
            printf(C_DIM "○ todo  " C_RESET);
        } else {
            printf("[todo]  ");
        }
        break;
    }
}

void ui_category_text(ChallengeCategory cat) {
    int color = ui_use_color();
    const char *label = category_to_str(cat);
    if (!color) {
        printf("%s", label);
        return;
    }
    if (cat == CATEGORY_PWN) {
        printf(C_ACCENT "%s" C_RESET, label);
    } else {
        printf(C_DIM "%s" C_RESET, label);
    }
}

void ui_progress_bar(int solved, int total, int width) {
    int color = ui_use_color();
    int filled = (total > 0) ? ((solved * width) / total) : 0;
    if (filled > width) {
        filled = width;
    }
    if (color) {
        fputs(C_ACCENT, stdout);
    }
    for (int i = 0; i < filled; i++) {
        fputs(color ? "━" : "#", stdout);
    }
    if (color) {
        fputs(C_DIM, stdout);
    }
    for (int i = filled; i < width; i++) {
        fputs(color ? "─" : "-", stdout);
    }
    if (color) {
        fputs(C_RESET, stdout);
    }
}

void ui_ok(const char *fmt, ...) {
    int color = ui_use_color();
    if (color) {
        printf("  " C_GREEN "✓" C_RESET " ");
    } else {
        printf("[OK] ");
    }
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

void ui_info(const char *fmt, ...) {
    int color = ui_use_color();
    if (color) {
        printf("  " C_ACCENT "◆" C_RESET " ");
    } else {
        printf("[*] ");
    }
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

void ui_warn(const char *fmt, ...) {
    int color = ui_use_color();
    if (color) {
        printf("  " C_YELLOW "▲" C_RESET " ");
    } else {
        printf("[!] ");
    }
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

void ui_err(const char *fmt, ...) {
    int color = ui_use_stderr_color();
    if (color) {
        fprintf(stderr, "  " C_RED "✗" C_RESET " Error: ");
    } else {
        fprintf(stderr, "Error: ");
    }
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}
