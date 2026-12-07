#ifndef UTILS_H
#define UTILS_H
#include <stddef.h>

int is_valid_number(const char *str);
int contains_ci(const char *keywords, const char *needle);
char *join_keywords(char *keywords[], int count);
char *allocate_buffer(size_t size);
size_t calculate_buffer_size(char *keywords[], int count);
int resolve_db_path(char *out, size_t size);
#endif // !UTILS_H
