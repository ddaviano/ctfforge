#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/utils.h"

int main(void) {
    // is_valid_number
    assert(is_valid_number("2025") == 1);
    assert(is_valid_number("0") == 1);
    assert(is_valid_number("123456789") == 1);
    assert(is_valid_number("20a5") == 0);
    assert(is_valid_number("") == 0);
    assert(is_valid_number(NULL) == 0);
    assert(is_valid_number("-1") == 0);
    assert(is_valid_number(" 25") == 0);
    assert(is_valid_number("2.5") == 0);

    // allocate_buffer
    char *p = allocate_buffer(16);
    assert(p != NULL);
    strcpy(p, "hello");
    assert(strcmp(p, "hello") == 0);
    free(p);
    char *z = allocate_buffer(0);
    free(z);

    // calculate_buffer_size
    char *k1[] = {"hello"};
    char *k2[] = {"buffer", "overflow"};
    char *k3[] = {"a", "bb", "ccc"};
    char *bad[] = {"a", NULL, "c"};
    
    assert(calculate_buffer_size(k1, 1) == 6);
    assert(calculate_buffer_size(k2, 2) == 16);
    assert(calculate_buffer_size(k3, 3) == 9);
    assert(calculate_buffer_size(k3, 0) == 0);
    assert(calculate_buffer_size(NULL, 3) == 0);
    assert(calculate_buffer_size(bad, 3) == 0);

    // join_keywords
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

    // contains_ci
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

    printf("Test utils... PASSED\n");
    return 0;
}
