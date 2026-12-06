#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "../include/storage.h"
#include "../include/cmd_list.h"

void capture_stdout(void (*func)(void), char *buffer, size_t max_len) {
    FILE *fp = freopen("temp_filter.txt", "w", stdout);
    if (!fp) return;
    func();
    fflush(stdout);
    freopen("/dev/tty", "w", stdout);
    FILE *read_fp = fopen("temp_filter.txt", "r");
    if (read_fp) {
        size_t bytes = fread(buffer, 1, max_len - 1, read_fp);
        buffer[bytes] = '\0';
        fclose(read_fp);
    }
    remove("temp_filter.txt");
}

char *args_a1[] = {"ctfforge", "list", NULL};
void run_list_a1(void) { cmd_list(2, args_a1); }

char *args_a2[] = {"ctfforge", "list", "-c", "pwn", NULL};
void run_list_a2(void) { cmd_list(4, args_a2); }

int main(void) {
    db_init(":memory:");
    
    db_insert("Pwn Challenge", "CTF", CATEGORY_PWN, 2024, "path/pwn");
    db_insert("Rev Challenge", "CTF", CATEGORY_REV, 2024, "path/rev");
    
    char out[1024];

    capture_stdout(run_list_a1, out, sizeof(out));
    assert(strstr(out, "Pwn Challenge") != NULL);
    assert(strstr(out, "Rev Challenge") != NULL);
    
    capture_stdout(run_list_a2, out, sizeof(out));
    assert(strstr(out, "Pwn Challenge") != NULL);
    assert(strstr(out, "Rev Challenge") == NULL);
    
    db_close();
    printf("Test filter... PASSED\n");
    return 0;
}
