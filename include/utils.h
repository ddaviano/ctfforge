#ifndef UTILS_H
#define UTILS_H
#include "ctfforge.h"
#include <stddef.h>
#include <stdio.h>

int is_valid_number(const char *str);
int contains_ci(const char *keywords, const char *needle);
char *join_keywords(char *keywords[], int count);
char *allocate_buffer(size_t size);
size_t calculate_buffer_size(char *keywords[], int count);
int resolve_db_path(char *out, size_t size);
int ensure_parent_dir(const char *path);
void fprint_safe(FILE *stream, const char *str);
void print_safe(const char *str);
void fprint_json_escaped(FILE *stream, const char *str);
void fprint_challenge_json(FILE *stream, const Challenge *c);
int has_control_chars(const char *str);
const char *category_to_str(ChallengeCategory cat);
const char *status_to_str(ChallengeStatus status);
int parse_category(const char *str, ChallengeCategory *out);
int parse_status(const char *str, ChallengeStatus *out);
int parse_year_str(const char *str, int *out_year);
int parse_year_str(const char *str, int *out_year);
int current_year(void);
int parse_positive_id(const char *str, unsigned int *out_id);
int normalize_path(const char *in, char *out, size_t size);
int parse_remote_endpoint(const char *remote, char *host, size_t host_sz,
                          int *out_port);
int remove_dir_recursive(const char *path);
int normalize_path(const char *in, char *out, size_t size);
int resolve_real_path(const char *in, char *out, size_t size);

#endif // !UTILS_H
