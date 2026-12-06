#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "../include/ctfforge.h"
#include "../include/storage.h"
#include "../include/cmd_list.h"  
#include "../include/cmd_show.h"
#include "../include/cmd_add.h"

void capture_stdout(void (*func)(void), char *buffer, size_t max_len) {
    FILE *fp = freopen("temp_out.txt", "w", stdout);
    if (!fp) return;
    
    func();
    
    fflush(stdout);
    freopen("/dev/tty", "w", stdout);
    
    FILE *read_fp = fopen("temp_out.txt", "r");
    if (read_fp) {
        size_t bytes = fread(buffer, 1, max_len - 1, read_fp);
        buffer[bytes] = '\0';
        fclose(read_fp);
    }
    remove("temp_out.txt");
}

char *args_a1[] = {"ctfforge", "list", NULL};
void run_list_a1(void) { cmd_list(2, args_a1); }

char *args_a2[] = {"ctfforge", "list", "-c", "pwn", NULL};
void run_list_a2(void) { cmd_list(4, args_a2); }

char *args_a3[] = {"ctfforge", "list", "-y", "2024", NULL};
void run_list_a3(void) { cmd_list(4, args_a3); }

int main(void) {
    db_init(":memory:");
    
    db_insert("Buffer Overflow", "picoCTF", CATEGORY_PWN, 2025, "path/a");
    db_insert("Simple XOR", "CTF Example", CATEGORY_REV, 2024, "path/b");

    char out[1024];

    capture_stdout(run_list_a1, out, sizeof(out));
    assert(strstr(out, "Buffer Overflow") != NULL);
    assert(strstr(out, "Simple XOR") != NULL);

    capture_stdout(run_list_a2, out, sizeof(out));
    assert(strstr(out, "Buffer Overflow") != NULL);
    assert(strstr(out, "Simple XOR") == NULL); // Harusnya tidak muncul

    capture_stdout(run_list_a3, out, sizeof(out));
    assert(strstr(out, "Simple XOR") != NULL); // Harus muncul
    assert(strstr(out, "Buffer Overflow") == NULL); // Harusnya tidak muncul

    char *a6[] = {"ctfforge", "list", "-c", "web", NULL};
    assert(cmd_list(4, a6) == 1);
    
    char *a7[] = {"ctfforge", "list", "-y", "1999", NULL};
    assert(cmd_list(4, a7) == 1);
    
    char *c1[] = {"ctfforge", "add", "-n", "Test Chal", "-e", "Test Ev", "-c", "pwn", "-y", "2023", "-p", "path/test"};
    assert(cmd_add(12, c1) == 0);

    char *c2[] = {"ctfforge", "show", "1"};
    assert(cmd_show(3, c2) == 0);
    
    db_close();
    printf("Test cli... PASSED\n");
    return 0;
}
