#include "../include/utils.h"
#include <asm-generic/errno-base.h>
#include <ctype.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>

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

        total += strlen(keywords[i]);
    }

    total += (count - 1);
    total += 1;
    return total;
}

int resolve_db_path(char *out, size_t size) {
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
