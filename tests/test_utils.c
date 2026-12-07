#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/utils.h"

int main(void) {
    assert(is_valid_number("2025") == 1);
    assert(is_valid_number("0") == 1);
    assert(is_valid_number("123456789") == 1);
    assert(is_valid_number("20a5") == 0);
    assert(is_valid_number("") == 0);
    assert(is_valid_number(NULL) == 0);
    assert(is_valid_number("-1") == 0);
    assert(is_valid_number(" 25") == 0);
    assert(is_valid_number("2.5") == 0);

    char *p = allocate_buffer(16);
    assert(p != NULL);
    strcpy(p, "hello");
    assert(strcmp(p, "hello") == 0);
    free(p);
    char *z = allocate_buffer(0);
    free(z);

    char *k1[] = {"hello"};
    char *k2[] = {"buffer", "overflow"};
    char *k3[] = {"a", "bb", "ccc"};
    char *bad[] = {"a", NULL, "c"};
    
    assert(calculate_buffer_size(k1, 1) == 6);
    assert(calculate_buffer_size(k2, 2) == 16);
    assert(calculate_buffer_size(k3, 3) == 9);
    assert(calculate_buffer_size(k3, 0) == 0);
    assert(calculate_buffer_size(k3, -1) == 0);
    assert(calculate_buffer_size(NULL, 3) == 0);
    assert(calculate_buffer_size(bad, 3) == 0);

    char *r = join_keywords(k1, 1);
    assert(r != NULL && strcmp(r, "hello") == 0);
    free(r);
    r = join_keywords(k2, 2);
    assert(r != NULL && strcmp(r, "buffer overflow") == 0);
    free(r);
    r = join_keywords(k3, 3);
    assert(r != NULL && strcmp(r, "a bb ccc") == 0);
    free(r);
    
    assert(join_keywords(NULL, 0) == NULL);
    assert(join_keywords(k3, 0) == NULL);
    assert(join_keywords(k3, -1) == NULL);
    assert(join_keywords(bad, 3) == NULL);

    assert(contains_ci("Buffer Overflow 1", "Buffer") == 1);
    assert(contains_ci("Buffer Overflow 1", "buffer") == 1);
    assert(contains_ci("Buffer Overflow 1", "BUFFER") == 1);
    assert(contains_ci("Buffer Overflow 1", "BuFfEr") == 1);
    assert(contains_ci("Buffer Overflow 1", "overflow") == 1);
    assert(contains_ci("Buffer Overflow 1", "xyz") == 0);
    assert(contains_ci("Simple XOR", "xor") == 1);
    assert(contains_ci("Simple XOR", "buf") == 0);
    assert(contains_ci("Stack Smash", "stack") == 1);
    assert(contains_ci("Stack Smash", "smash") == 1);
    assert(contains_ci("abc", "") == 1);
    assert(contains_ci("abc", NULL) == 1);
    assert(contains_ci(NULL, "x") == 0);
    assert(contains_ci("ab", "abc") == 0);

    assert(has_control_chars("normal_text-123") == 0);
    assert(has_control_chars("esc\x1b[31m") == 1);
    assert(has_control_chars("new\nline") == 1);
    assert(has_control_chars("del\x7f" "char") == 1);
    assert(has_control_chars(NULL) == 0);

    char db_buf[64];
    assert(resolve_db_path(NULL, sizeof(db_buf)) == 0);
    assert(resolve_db_path(db_buf, 0) == 0);
    assert(ensure_parent_dir(NULL) == 0);

    char np[64];
    assert(normalize_path("challenges/foo///", np, sizeof(np)) == 1);
    assert(strcmp(np, "challenges/foo") == 0);
    assert(normalize_path("/", np, sizeof(np)) == 1);
    assert(strcmp(np, "/") == 0);

    char host[64];
    int port = 0;
    assert(parse_remote_endpoint("pwn.ctf.org:1337", host, sizeof(host), &port) == 1);
    assert(strcmp(host, "pwn.ctf.org") == 0 && port == 1337);
    assert(parse_remote_endpoint("nc 10.0.0.1 9001", host, sizeof(host), &port) == 1);
    assert(strcmp(host, "10.0.0.1") == 0 && port == 9001);
    assert(parse_remote_endpoint("bad:99999", host, sizeof(host), &port) == 0);

    printf("Test utils... PASSED\n");
    return 0;
}
