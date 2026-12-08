#define _DEFAULT_SOURCE
#include <linux/limits.h>
#include "../include/utils.h"
#include <ctype.h>
#include <limits.h>
#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

#define CATEGORY_TABLE_LEN (sizeof(CATEGORY_TABLE) / sizeof(CATEGORY_TABLE[0]))

typedef struct {
    ChallengeCategory cat;
    const char *canonical;
    const char *alias;
} CategoryMap;

static const CategoryMap CATEGORY_TABLE[] = {
    {CATEGORY_PWN,       "pwn",      "binary"},
    {CATEGORY_REV,       "rev",      "reverse"},
    {CATEGORY_WEB,       "web",      NULL},
    {CATEGORY_CRYPTO,    "crypto",   "cryptography"},
    {CATEGORY_FORENSICS, "forensics", "forensic"},
    {CATEGORY_MISC,      "misc",     "miscellaneous"},
    {CATEGORY_OSINT,     "osint",    NULL},
};


int is_valid_number(const char *str) {
    if (str == NULL || *str == '\0') {
        return 0;
    }

    for (size_t i = 0; str[i] != '\0'; i++) {
        if (!isdigit((unsigned char)str[i])) {
            return 0;
        }
    }
    return 1;
}

int contains_ci(const char *haystack, const char *needle) {
    if (needle == NULL || *needle == '\0') {
        return 1;
    }

    if (haystack == NULL) {
        return 0;
    }

    size_t nlen = strlen(needle);

    for (size_t i = 0; haystack[i] != '\0'; i++) {
        size_t j = 0;
        while (j < nlen && haystack[i + j] != '\0' &&
               tolower((unsigned char)haystack[i + j]) ==
                   tolower((unsigned char)needle[j])) {
            j++;
        }

        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

char *join_keywords(char *keywords[], int count) {
    if (keywords == NULL) {
        fprintf(stderr, "Error: keywords is NULL\n");
        return NULL;
    }

    if (count <= 0) {
        fprintf(stderr, "Error: count must be > 0\n");
        return NULL;
    }

    size_t size = calculate_buffer_size(keywords, count);

    if (size == 0) {
        fprintf(stderr, "Error: Invalid keywords (NULL Element)\n");
        return NULL;
    }

    char *buffer = allocate_buffer(size);
    if (buffer == NULL) {
        return NULL;
    }
    char *p = buffer;
    for (int i = 0; i < count; i++) {
        if (i > 0) {
            *p++ = ' ';
        }
        size_t len = strlen(keywords[i]);
        memcpy(p, keywords[i], len);
        p += len;
    }
    *p = '\0';

    return buffer;
}

char *allocate_buffer(size_t size) {
    char *buffer = malloc(size);

    if (buffer == NULL) {
        fprintf(stderr, "Error: alokasi memori gagal\n");
        return NULL;
    }

    return buffer;
}

size_t calculate_buffer_size(char *keywords[], int count) {
    if (keywords == NULL) {
        return 0;
    }

    if (count <= 0) {
        return 0;
    }

    size_t total = 0;

    for (int i = 0; i < count; i++) {
        if (keywords[i] == NULL) {
            return 0;
        }

        size_t len = strlen(keywords[i]);
        if (len > SIZE_MAX - total) {
            return 0;
        }
        total += len;
    }

    size_t extra = (size_t)count;
    if (extra > SIZE_MAX - total) {
        return 0;
    }
    total += extra;
    return total;
}

int resolve_db_path(char *out, size_t size) {
    if (out == NULL || size == 0) {
        return 0;
    }

    const char *xdg = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    int n;

    if (xdg != NULL && xdg[0] == '/') {
        n = snprintf(out, size, "%s/ctfforge/ctfforge.db", xdg);
    } else if (home != NULL && home[0] == '/') {
        n = snprintf(out, size, "%s/.local/share/ctfforge/ctfforge.db", home);
    } else {
        return 0;
    }

    if (n < 0 || (size_t)n >= size) {
        return 0;
    }
    return 1;
}

int ensure_parent_dir(const char *path) {
    if (path == NULL) {
        return 0;
    }

    char tmp[1024];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) {
        return 0;
    }

    memcpy(tmp, path, len + 1);

    char *last = strrchr(tmp, '/');
    if (last == NULL || last == tmp) {
        return 1;
    }

    *last = '\0';

    for (char *p = tmp + 1;*p != '\0';p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                return 0;
            }
            *p = '/';
        }
    }

    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
        return 0;
    }
    return 1;
}

void fprint_safe(FILE *stream, const char *str) {
    if (!stream || !str) {
        return;
    }
    for (size_t i = 0; str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c >= 32 && c <= 126) {
            fputc(c, stream);
        }
    }
}

void print_safe(const char *str) {
    fprint_safe(stdout, str);
}

int has_control_chars(const char *str) {
    if (!str) {
        return 0;
    }
    for (size_t i = 0; str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c < 32 || c == 127) {
            return 1;
        }
    }
    return 0;
}

void fprint_json_escaped(FILE *stream, const char *str) {
    if (!stream) {
        return;
    }
    fputc('"', stream);
    if (str) {
        for (size_t i = 0; str[i] != '\0'; i++) {
            unsigned char c = (unsigned char)str[i];
            switch (c) {
            case '"': fputs("\\\"", stream); break;
            case '\\': fputs("\\\\", stream); break;
            case '\b': fputs("\\b", stream); break;
            case '\f': fputs("\\f", stream); break;
            case '\n': fputs("\\n", stream); break;
            case '\r': fputs("\\r", stream); break;
            case '\t': fputs("\\t", stream); break;
            default:
                if (c < 32 || c == 127) {
                    fprintf(stream, "\\u%04x", c);
                } else {
                    fputc(c, stream);
                }
                break;
            }
        }
    }
    fputc('"', stream);
}

void fprint_challenge_json(FILE *stream, const Challenge *c) {
    if (!stream || !c) {
        return;
    }
    fprintf(stream, "{\"id\":%u,\"name\":", c->id);
    fprint_json_escaped(stream, c->name);
    fputs(",\"event\":", stream);
    fprint_json_escaped(stream, c->event);
    fputs(",\"category\":", stream);
    fprint_json_escaped(stream, category_to_str(c->category));
    fprintf(stream, ",\"year\":%u,\"path\":", c->year);
    fprint_json_escaped(stream, c->path);
    fputs(",\"status\":", stream);
    fprint_json_escaped(stream, status_to_str(c->status));
    fputs(",\"notes\":", stream);
    fprint_json_escaped(stream, c->notes);
    fputs(",\"binary_path\":", stream);
    fprint_json_escaped(stream, c->binary_path);
    fputs(",\"elf_summary\":", stream);
    fprint_json_escaped(stream, c->elf_summary);
    fputs(",\"flag\":", stream);
    fprint_json_escaped(stream, c->flag);
    fputs(",\"remote\":", stream);
    fprint_json_escaped(stream, c->remote);
    fputc('}', stream);
}

const char *category_to_str(ChallengeCategory cat) {
    for (size_t i = 0;i < CATEGORY_TABLE_LEN;i++) {
        if (CATEGORY_TABLE[i].cat == cat) {
            return CATEGORY_TABLE[i].canonical;
        }
    }
    return "Unknown";
}

int parse_category(const char *str, ChallengeCategory *out) {
    if (!str || !out) {
        return 0;
    }

    for (size_t i = 0;i < CATEGORY_TABLE_LEN;i++) {
        if (strcmp(str, CATEGORY_TABLE[i].canonical) == 0 || (CATEGORY_TABLE[i].alias != NULL && strcmp(str, CATEGORY_TABLE[i].alias) == 0)) {
            *out = CATEGORY_TABLE[i].cat;
            return 1;
        }
    }
    return 0;
}

const char *status_to_str(ChallengeStatus status) {
    switch (status) {
    case STATUS_IN_PROGRESS: return "wip";
    case STATUS_SOLVED: return "solved";
    case STATUS_TODO:
    default: return "todo";
    }
}

int parse_status(const char *str, ChallengeStatus *out) {
    if (!str || !out) {
        return 0;
    }
    if (strcmp(str, "todo") == 0) {
        *out = STATUS_TODO;
        return 1;
    }
    if (strcmp(str, "wip") == 0 || strcmp(str, "in-progress") == 0) {
        *out = STATUS_IN_PROGRESS;
        return 1;
    }
    if (strcmp(str, "solved") == 0) {
        *out = STATUS_SOLVED;
        return 1;
    }
    return 0;
}

int parse_year_str(const char *str, int *out_year) {
    if (!str || !out_year || !is_valid_number(str)) {
        return 0;
    }
    char *endptr = NULL;
    errno = 0;
    long val = strtol(str, &endptr, 10);
    if (errno == ERANGE || endptr == str || *endptr != '\0' || val < 2000 ||
        val > 2100) {
        return 0;
    }
    *out_year = (int)val;
    return 1;
}

int current_year(void) {
    time_t now = time(NULL);
    struct tm tm_now;
    if (now != (time_t)-1 && localtime_r(&now, &tm_now) != NULL) {
        int y = tm_now.tm_year + 1900;
        if (y >= 2000 && y <= 2100) {
            return y;
        }
    }
    return 2026;
}

int parse_positive_id(const char *str, unsigned int *out_id) {
    if (!str || !out_id || !is_valid_number(str)) {
        return 0;
    }
    char *endptr = NULL;
    errno = 0;
    long val = strtol(str, &endptr, 10);
    if (errno == ERANGE || endptr == str || *endptr != '\0' || val <= 0 ||
        val > 2147483647L) {
        return 0;
    }
    *out_id = (unsigned int)val;
    return 1;
}

int normalize_path(const char *in, char *out, size_t size) {
    if (!in || !out || size == 0 || in[0] == '\0') {
        return 0;
    }
    size_t len = strlen(in);
    while (len > 1 && in[len - 1] == '/') {
        len--;
    }
    if (len >= size) {
        return 0;
    }
    memcpy(out, in, len);
    out[len] = '\0';
    return 1;
}

int resolve_real_path(const char *in, char *out, size_t size) {
    if (!in || !out || size == 0 || in[0] == '\0') {
        return 0;
    }
    char resolved[PATH_MAX];
    if (realpath(in, resolved) == NULL) {
        return 0;
    }
    size_t len = strlen(resolved);
    if (len >= size) {
        return 0;
    }
    memcpy(out, resolved, len + 1);
    return 1;
}

int parse_remote_endpoint(const char *remote, char *host, size_t host_sz,
                          int *out_port) {
    if (!remote || !host || host_sz == 0 || !out_port) {
        return 0;
    }
    const char *p = remote;
    if (strncmp(p, "nc ", 3) == 0) {
        p += 3;
        while (*p == ' ') {
            p++;
        }
    }
    const char *sep = strchr(p, ':');
    if (!sep) {
        sep = strchr(p, ' ');
    }
    if (!sep || sep == p) {
        return 0;
    }
    size_t hlen = (size_t)(sep - p);
    if (hlen >= host_sz) {
        return 0;
    }
    const char *port_str = sep + 1;
    while (*port_str == ' ') {
        port_str++;
    }
    if (!is_valid_number(port_str)) {
        return 0;
    }
    char *endptr = NULL;
    errno = 0;
    long port = strtol(port_str, &endptr, 10);
    if (errno == ERANGE || endptr == port_str || *endptr != '\0' || port < 1 ||
        port > 65535) {
        return 0;
    }
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    *out_port = (int)port;
    return 1;
}

int remove_dir_recursive(const char *path) {
    if (!path || path[0] == '\0') {
        return -1;
    }

    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }

    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }

    DIR *dir = opendir(path);
    if (!dir) {
        return -1;
    }

    struct dirent *entry;
    int rc = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[1024];
        int n = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            rc = -1;
            continue;
        }
        if (remove_dir_recursive(child) != 0) {
            rc = -1;
        }
    }
    closedir(dir);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}
