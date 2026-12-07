#ifndef ELF_TRIAGE_H
#define ELF_TRIAGE_H
#include <stddef.h>

typedef struct {
    int is_elf;
    char arch[32];
    char endian[8];
    char type[16];
    int pie;
    int nx;
    int relro; /* 0 = None, 1 = Partial, 2 = Full */
    int canary;
    int stripped;
    char interp[128];
    char rpath[256];
    char sinks[256];
    char win_syms[128];
} ElfTriage;

int elf_analyze_file(const char *path, ElfTriage *out);
void elf_format_summary(const ElfTriage *info, char *out, size_t size);
int elf_find_challenge_binary(const char *path, char *out_bin, size_t size);
void elf_find_companions(const char *path, char *out_libc, size_t libc_sz,
                         char *out_ld, size_t ld_sz, int *out_dockerfile);
int elf_try_triage_path(const char *path, char *out_bin, size_t bin_sz,
                        char *out_summary, size_t sum_sz);
int elf_ensure_executable(const char *path);

#endif
