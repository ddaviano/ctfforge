#define _POSIX_C_SOURCE 200809L
#include "../include/elf_triage.h"
#include "../include/utils.h"
#include <stddef.h>
#include <sys/types.h>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ELF_MAX_FILE_BYTES (256LL * 1024LL * 1024LL)

static const char *elf_arch_name(GElf_Half machine) {
    switch (machine) {
    case EM_X86_64: return "x86_64";
    case EM_386: return "x86";
    case EM_AARCH64: return "aarch64";
    case EM_ARM: return "arm";
    case EM_RISCV: return "riscv";
    case EM_MIPS: return "mips";
    case EM_PPC64: return "ppc64";
    case EM_PPC: return "ppc";
    default: return "unknown";
    }
}

static const char *elf_type_name(GElf_Half type) {
    switch (type) {
    case ET_EXEC: return "EXEC";
    case ET_DYN: return "DYN";
    case ET_REL: return "REL";
    default: return "OTHER";
    }
}

static int is_stack_chk_symbol(const char *name) {
    if (!name) {
        return 0;
    }

    return strncmp(name, "__stack_chk_fail", 16) == 0 ||
           strncmp(name, "__stack_chk_guard", 17) == 0;
}

static void append_unique_token(char *buf, size_t buf_sz, const char *tok) {
    if (!buf || buf_sz == 0 || !tok || tok[0] == '\0') {
        return;
    }

    char clean[64];
    size_t len = strcspn(tok, "@");
    if (len == 0) {
        return;
    }

    if (len >= sizeof(clean)) {
        len = sizeof(clean) - 1;
    }

    memcpy(clean, tok, len);
    clean[len] = '\0';

    size_t cur_len = strlen(buf);
    const char *p = buf;
    while ((p = strstr(p, clean)) != NULL) {
        int left_ok = (p == buf || p[-1] == ' ');
        int right_ok = (p[len] == '\0' || p[len] == ',');
        if (left_ok && right_ok) {
            return;
        }
        p += len;
    }

    if (cur_len == 0) {
        snprintf(buf, buf_sz, "%s", clean);
    } else if (cur_len + 2 + len < buf_sz) {
        snprintf(buf + cur_len, buf_sz - cur_len, ", %s", clean);
    }
}

static int is_interesting_sink(const char *name) {
    static const char *const sinks[] = {
        "gets",    "strcpy", "strcat",  "sprintf", "vsprintf", "scanf",
        "sscanf",  "system", "execve",  "popen",   "mprotect", "printf",
        "ptrace",  "memcpy", "read",    NULL};
    if (!name) {
        return 0;
    }
    size_t base_len = strcspn(name, "@");
    for (int i = 0; sinks[i] != NULL; i++) {
        if (strlen(sinks[i]) == base_len &&
            strncmp(name, sinks[i], base_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_win_symbol(const char *name) {
    if (!name) {
        return 0;
    }
    return strcmp(name, "win") == 0 || strcmp(name, "flag") == 0 ||
           strcmp(name, "get_flag") == 0 || strcmp(name, "print_flag") == 0 ||
           strcmp(name, "backdoor") == 0 || strcmp(name, "shell") == 0;
}

static int is_git_lfs_pointer(int fd, off_t file_size) {
    static const char lsf_magic[] = "version https://git-lfs.github.com/spec/v1";
    const size_t magic_len = sizeof(lsf_magic) - 1;

    if (file_size < (off_t)magic_len || file_size > 1024) {
        return 0;
    }

    char buffer[48];
    ssize_t nr = pread(fd, buffer, magic_len, 0);
    if (nr != (ssize_t)magic_len) {
        return 0;
    }

    return memcmp(buffer, lsf_magic, magic_len) == 0;
}

int elf_analyze_file(const char *path, ElfTriage *out) {
    if (!path || path[0] == '\0' || !out) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    out->stripped = 1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return 0;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }

    if (is_git_lfs_pointer(fd, st.st_size)) {
        fprintf(stderr, "Warning: %s adalah pointer Git LFS (jalankan 'git lfs pull' untuk mengunduh biner asli)\n", path);
        close(fd);
        return 0;
    }

    if (st.st_size < (off_t)sizeof(Elf32_Ehdr) || st.st_size > ELF_MAX_FILE_BYTES) {
        close(fd);
        return 0;
    }

    if (elf_version(EV_CURRENT) == EV_NONE) {
        close(fd);
        return 0;
    }

    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf || elf_kind(elf) != ELF_K_ELF) {
        if (elf) {
            elf_end(elf);
        }
        close(fd);
        return 0;
    }

    GElf_Ehdr ehdr;
    if (gelf_getehdr(elf, &ehdr) == NULL) {
        elf_end(elf);
        close(fd);
        return 0;
    }

    out->is_elf = 1;
    snprintf(out->arch, sizeof(out->arch), "%s",
             elf_arch_name(ehdr.e_machine));
    snprintf(out->endian, sizeof(out->endian), "%s",
             (ehdr.e_ident[EI_DATA] == ELFDATA2MSB) ? "BE" : "LE");
    snprintf(out->type, sizeof(out->type), "%s", elf_type_name(ehdr.e_type));
    out->pie = (ehdr.e_type == ET_DYN) ? 1 : 0;

    int has_relro = 0;
    int bind_now = 0;
    size_t phnum = 0;
    if (elf_getphdrnum(elf, &phnum) == 0) {
        for (size_t i = 0; i < phnum; i++) {
            GElf_Phdr phdr;
            if (gelf_getphdr(elf, (int)i, &phdr) == NULL) {
                break;
            }
            if (phdr.p_type == PT_GNU_STACK) {
                out->nx = ((phdr.p_flags & PF_X) == 0) ? 1 : 0;
            } else if (phdr.p_type == PT_GNU_RELRO) {
                has_relro = 1;
            } else if (phdr.p_type == PT_INTERP && phdr.p_filesz > 0 &&
                       phdr.p_offset <= (GElf_Off)st.st_size &&
                       phdr.p_filesz <=
                           (GElf_Xword)(st.st_size - (off_t)phdr.p_offset)) {
                size_t to_read = (phdr.p_filesz < sizeof(out->interp) - 1)
                                     ? (size_t)phdr.p_filesz
                                     : sizeof(out->interp) - 1;
                ssize_t nr =
                    pread(fd, out->interp, to_read, (off_t)phdr.p_offset);
                if (nr > 0) {
                    out->interp[nr] = '\0';
                }
            }
        }
    }

    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        if (gelf_getshdr(scn, &shdr) == NULL) {
            continue;
        }

        if (shdr.sh_type == SHT_SYMTAB) {
            out->stripped = 0;
        }

        if (shdr.sh_type == SHT_DYNAMIC && shdr.sh_entsize > 0) {
            Elf_Data *data = elf_getdata(scn, NULL);
            if (data && data->d_size > 0) {
                size_t count = data->d_size / shdr.sh_entsize;
                for (size_t i = 0; i < count; i++) {
                    GElf_Dyn dyn;
                    if (gelf_getdyn(data, (int)i, &dyn) == NULL) {
                        break;
                    }
                    if (dyn.d_tag == DT_BIND_NOW) {
                        bind_now = 1;
                    } else if (dyn.d_tag == DT_FLAGS &&
                               (dyn.d_un.d_val & DF_BIND_NOW)) {
                        bind_now = 1;
                    } else if (dyn.d_tag == DT_FLAGS_1 &&
                               (dyn.d_un.d_val & DF_1_NOW)) {
                        bind_now = 1;
                    } else if ((dyn.d_tag == DT_RPATH ||
                                dyn.d_tag == DT_RUNPATH) &&
                               shdr.sh_link != SHN_UNDEF) {
                        const char *rp =
                            elf_strptr(elf, shdr.sh_link, dyn.d_un.d_val);
                        if (rp && rp[0] != '\0') {
                            snprintf(out->rpath, sizeof(out->rpath), "%s", rp);
                        }
                    } else if (dyn.d_tag == DT_NULL) {
                        break;
                    }
                }
            }
        } else if ((shdr.sh_type == SHT_SYMTAB || shdr.sh_type == SHT_DYNSYM) &&
                   shdr.sh_entsize > 0 && shdr.sh_link != SHN_UNDEF) {
            Elf_Data *data = elf_getdata(scn, NULL);
            if (data && data->d_size > 0) {
                size_t count = data->d_size / shdr.sh_entsize;
                for (size_t i = 0; i < count; i++) {
                    GElf_Sym sym;
                    if (gelf_getsym(data, (int)i, &sym) == NULL) {
                        break;
                    }
                    const char *sname =
                        elf_strptr(elf, shdr.sh_link, sym.st_name);
                    if (!sname || sname[0] == '\0') {
                        continue;
                    }
                    if (is_stack_chk_symbol(sname)) {
                        out->canary = 1;
                    }
                    if (shdr.sh_type == SHT_DYNSYM &&
                        is_interesting_sink(sname)) {
                        append_unique_token(out->sinks, sizeof(out->sinks),
                                            sname);
                    }
                    if (shdr.sh_type == SHT_SYMTAB && is_win_symbol(sname)) {
                        append_unique_token(out->win_syms,
                                            sizeof(out->win_syms), sname);
                    }
                }
            }
        }
    }

    if (!has_relro) {
        out->relro = 0;
    } else {
        out->relro = bind_now ? 2 : 1;
    }

    elf_end(elf);
    close(fd);
    return 1;
}

void elf_format_summary(const ElfTriage *info, char *out, size_t size) {
    if (!out || size == 0) {
        return;
    }
    if (!info || !info->is_elf) {
        out[0] = '\0';
        return;
    }

    const char *relro_str = (info->relro == 2)   ? "Full RELRO"
                            : (info->relro == 1) ? "Partial RELRO"
                                                 : "No RELRO";

    snprintf(out, size, "%s/%s | %s | %s | %s | %s | %s", info->arch,
             info->endian, info->pie ? "PIE" : "No PIE",
             info->nx ? "NX" : "No NX", relro_str,
             info->canary ? "Canary" : "No Canary",
             info->stripped ? "Stripped" : "Not Stripped");
}

static int score_elf_candidate(const char *path, const ElfTriage *info) {
    if (!info || !info->is_elf) {
        return 0;
    }
    int score = 10;
    if (strcmp(info->type, "EXEC") == 0 ||
        (strcmp(info->type, "DYN") == 0 && info->interp[0] != '\0')) {
        score += 50;
    } else if (strcmp(info->type, "DYN") == 0) {
        score += 20;
    }
    if (path && strstr(path, ".so") == NULL) {
        score += 10;
    }
    return score;
}

static void scan_dir_for_elf(const char *dir_path, int depth, char *best_path,
                             size_t best_size, int *best_score) {
    if (depth > 2) {
        return;
    }
    DIR *dir = opendir(dir_path);
    if (!dir) {
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[1024];
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            continue;
        }

        struct stat st;
        if (lstat(child, &st) != 0) {
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            scan_dir_for_elf(child, depth + 1, best_path, best_size,
                             best_score);
        } else if (S_ISREG(st.st_mode)) {
            ElfTriage info;
            if (elf_analyze_file(child, &info)) {
                int sc = score_elf_candidate(child, &info);
                if (sc > *best_score && strlen(child) < best_size) {
                    *best_score = sc;
                    snprintf(best_path, best_size, "%s", child);
                }
            }
        }
    }
    closedir(dir);
}

int elf_find_challenge_binary(const char *path, char *out_bin, size_t size) {
    if (!path || !out_bin || size == 0) {
        return 0;
    }
    out_bin[0] = '\0';

    struct stat st;
    if (lstat(path, &st) != 0) {
        return 0;
    }

    if (S_ISREG(st.st_mode)) {
        ElfTriage info;
        if (elf_analyze_file(path, &info) && strlen(path) < size) {
            snprintf(out_bin, size, "%s", path);
            return 1;
        }
        return 0;
    }

    if (S_ISDIR(st.st_mode)) {
        int best_score = 0;
        scan_dir_for_elf(path, 0, out_bin, size, &best_score);
        return best_score > 0;
    }

    return 0;
}

int elf_try_triage_path(const char *path, char *out_bin, size_t bin_sz,
                        char *out_summary, size_t sum_sz) {
    if (!path || !out_bin || bin_sz == 0 || !out_summary || sum_sz == 0) {
        return 0;
    }
    out_bin[0] = '\0';
    out_summary[0] = '\0';

    char found_bin[512] = {0};
    if (!elf_find_challenge_binary(path, found_bin, sizeof(found_bin))) {
        return 0;
    }

    if (!resolve_real_path(found_bin, out_bin, bin_sz)) {
        snprintf(out_bin, bin_sz, "%s", found_bin);
    }

    ElfTriage info;
    if (!elf_analyze_file(out_bin, &info)) {
        out_bin[0] = '\0';
        return 0;
    }

    elf_format_summary(&info, out_summary, sum_sz);
    return 1;
}

static void scan_companions_rec(const char *dir_path, int depth, char *out_libc,
                                size_t libc_sz, char *out_ld, size_t ld_sz,
                                int *out_dockerfile) {
    if (depth > 2) {
        return;
    }
    DIR *dir = opendir(dir_path);
    if (!dir) {
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[1024];
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            continue;
        }

        struct stat st;
        if (lstat(child, &st) != 0 || S_ISLNK(st.st_mode)) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            scan_companions_rec(child, depth + 1, out_libc, libc_sz, out_ld,
                                ld_sz, out_dockerfile);
        } else if (S_ISREG(st.st_mode)) {
            if (out_dockerfile && strcmp(entry->d_name, "Dockerfile") == 0) {
                *out_dockerfile = 1;
            }
            if (out_libc && out_libc[0] == '\0' &&
                strstr(entry->d_name, "libc") != NULL &&
                strstr(entry->d_name, ".so") != NULL &&
                strlen(child) < libc_sz) {
                snprintf(out_libc, libc_sz, "%s", child);
            }
            if (out_ld && out_ld[0] == '\0' &&
                strncmp(entry->d_name, "ld-", 3) == 0 &&
                strstr(entry->d_name, ".so") != NULL &&
                strlen(child) < ld_sz) {
                snprintf(out_ld, ld_sz, "%s", child);
            }
        }
    }
    closedir(dir);
}

void elf_find_companions(const char *path, char *out_libc, size_t libc_sz,
                         char *out_ld, size_t ld_sz, int *out_dockerfile) {
    if (out_libc && libc_sz > 0) {
        out_libc[0] = '\0';
    }
    if (out_ld && ld_sz > 0) {
        out_ld[0] = '\0';
    }
    if (out_dockerfile) {
        *out_dockerfile = 0;
    }
    if (!path || path[0] == '\0') {
        return;
    }

    char dir_buf[512] = {0};
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        snprintf(dir_buf, sizeof(dir_buf), "%s", path);
    } else if (S_ISREG(st.st_mode)) {
        const char *slash = strrchr(path, '/');
        if (slash && slash != path) {
            size_t dlen = (size_t)(slash - path);
            if (dlen < sizeof(dir_buf)) {
                memcpy(dir_buf, path, dlen);
                dir_buf[dlen] = '\0';
            }
        } else {
            snprintf(dir_buf, sizeof(dir_buf), ".");
        }
    } else {
        return;
    }

    if (dir_buf[0] != '\0') {
        scan_companions_rec(dir_buf, 0, out_libc, libc_sz, out_ld, ld_sz,
                            out_dockerfile);
    }
}

int elf_ensure_executable(const char *path) {
    if (!path || path[0] == '\0') {
        return 0;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return 0;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }

    if ((st.st_mode & S_IXUSR) == 0) {
        mode_t new_mode = (st.st_mode & 0777) | S_IXUSR;
        if (st.st_mode & S_IRGRP) {
            new_mode |= S_IXGRP;
        }
        if (st.st_mode & S_IROTH) {
            new_mode |= S_IXOTH;
        }
        if (fchmod(fd, new_mode) == 0) {
            printf("[INFO] Menambahkan izin eksekusi (+x) pada %s\n", path);
        }
    }

    close(fd);
    return 1;
}

typedef struct {
    const unsigned char *bytes;
    size_t len;
    const char *disasm;
    int arch_mode; /* 0 = both, 1 = x86_64 only, 2 = x86 only */
} GadgetPattern;

static void add_gadget_hit(ElfGadgetReport *out, unsigned long long vaddr,
                           const char *disasm) {
    if (out->gadget_count >= ELF_MAX_GADGETS) {
        return;
    }

    for (size_t i = 0; i < out->gadget_count; i++) {
        if (strcmp(out->gadgets[i].disasm, disasm) == 0) {
            return;        }
    }

    out->gadgets[out->gadget_count].vaddr = vaddr;
    snprintf(out->gadgets[out->gadget_count].disasm,
             sizeof(out->gadgets[out->gadget_count].disasm), "%s", disasm);
    out->gadget_count++;
}

static void add_string_hit(ElfGadgetReport *out, unsigned long long vaddr,
                           const char *val) {
    if (out->string_count >= ELF_MAX_STRINGS) {
        return;
    }
    for (size_t i = 0; i < out->string_count; i++) {
        if (strcmp(out->strings[i].value, val) == 0) {
            return;
        }
    }
    out->strings[out->string_count].vaddr = vaddr;
    snprintf(out->strings[out->string_count].value,
             sizeof(out->strings[out->string_count].value), "%s", val);
    out->string_count++;
}

static void scan_exec_section(const unsigned char *buf, size_t size,
                              unsigned long long base_vaddr, int is_x86_64,
                              int is_x86, ElfGadgetReport *out) {
    static const unsigned char p_ret[]         = {0xc3};
    static const unsigned char p_leave_ret[]   = {0xc9, 0xc3};
    static const unsigned char p_pop_rdi[]     = {0x5f, 0xc3};
    static const unsigned char p_pop_rsi[]     = {0x5e, 0xc3};
    static const unsigned char p_pop_rsi_r15[] = {0x5e, 0x41, 0x5f, 0xc3};
    static const unsigned char p_pop_rdx[]     = {0x5a, 0xc3};
    static const unsigned char p_pop_rax[]     = {0x58, 0xc3};
    static const unsigned char p_pop_rbx[]     = {0x5b, 0xc3};
    static const unsigned char p_pop_rcx[]     = {0x59, 0xc3};
    static const unsigned char p_pop_rbp[]     = {0x5d, 0xc3};
    static const unsigned char p_syscall[]     = {0x0f, 0x05};
    static const unsigned char p_syscall_ret[] = {0x0f, 0x05, 0xc3};
    static const unsigned char p_int80[]       = {0xcd, 0x80};
    static const unsigned char p_int80_ret[]   = {0xcd, 0x80, 0xc3};
    static const unsigned char p_jmp_rsp[]     = {0xff, 0xe4};
    static const unsigned char p_call_rax[]    = {0xff, 0xd0};

    static const GadgetPattern patterns[] = {
        {p_pop_rdi,     sizeof(p_pop_rdi),     "pop rdi; ret",           1},
        {p_pop_rsi,     sizeof(p_pop_rsi),     "pop rsi; ret",           1},
        {p_pop_rsi_r15, sizeof(p_pop_rsi_r15), "pop rsi; pop r15; ret",  1},
        {p_pop_rdx,     sizeof(p_pop_rdx),     "pop rdx; ret",           1},
        {p_pop_rax,     sizeof(p_pop_rax),     "pop rax; ret",           1},
        {p_pop_rbx,     sizeof(p_pop_rbx),     "pop rbx; ret",           1},
        {p_pop_rcx,     sizeof(p_pop_rcx),     "pop rcx; ret",           1},
        {p_pop_rbp,     sizeof(p_pop_rbp),     "pop rbp; ret",           1},
        {p_syscall_ret, sizeof(p_syscall_ret), "syscall; ret",           1},
        {p_syscall,     sizeof(p_syscall),     "syscall",                1},
        {p_jmp_rsp,     sizeof(p_jmp_rsp),     "jmp rsp",                1},
        {p_call_rax,    sizeof(p_call_rax),    "call rax",               1},
        {p_pop_rax,     sizeof(p_pop_rax),     "pop eax; ret",           2},
        {p_pop_rbx,     sizeof(p_pop_rbx),     "pop ebx; ret",           2},
        {p_pop_rcx,     sizeof(p_pop_rcx),     "pop ecx; ret",           2},
        {p_pop_rdx,     sizeof(p_pop_rdx),     "pop edx; ret",           2},
        {p_pop_rsi,     sizeof(p_pop_rsi),     "pop esi; ret",           2},
        {p_pop_rdi,     sizeof(p_pop_rdi),     "pop edi; ret",           2},
        {p_pop_rbp,     sizeof(p_pop_rbp),     "pop ebp; ret",           2},
        {p_int80_ret,   sizeof(p_int80_ret),   "int 0x80; ret",          2},
        {p_int80,       sizeof(p_int80),       "int 0x80",               2},
        {p_jmp_rsp,     sizeof(p_jmp_rsp),     "jmp esp",                2},
        {p_call_rax,    sizeof(p_call_rax),    "call eax",               2},
        {p_leave_ret,   sizeof(p_leave_ret),   "leave; ret",             0},
        {p_ret,         sizeof(p_ret),         "ret",                    0},
    };

    if (!is_x86_64 && !is_x86) {
        return;
    }

    for (size_t off = 0; off < size; off++) {
        for (size_t p = 0; p < sizeof(patterns) / sizeof(patterns[0]); p++) {
            if (patterns[p].arch_mode == 1 && !is_x86_64) continue;
            if (patterns[p].arch_mode == 2 && !is_x86) continue;
            if (off + patterns[p].len > size) continue;
            if (memcmp(buf + off, patterns[p].bytes, patterns[p].len) == 0) {
                add_gadget_hit(out, base_vaddr + off, patterns[p].disasm);
            }
        }
    }
}

static void scan_rodata_strings(const unsigned char *buf, size_t size,
                                unsigned long long base_vaddr,
                                ElfGadgetReport *out) {
    static const char *const targets[] = {
        "/bin/sh", "/bin/bash", "sh", "flag.txt", "flag", "cat flag", "%s", "%n"};

    for (size_t off = 0; off < size; off++) {
        for (size_t t = 0; t < sizeof(targets) / sizeof(targets[0]); t++) {
            size_t tlen = strlen(targets[t]);
            if (off + tlen + 1 > size) continue;
            if (buf[off + tlen] != '\0') continue;
            if (off > 0 && buf[off - 1] >= 32 && buf[off - 1] <= 126) {
                continue; /* Hindari substring di tengah kata */
            }
            if (memcmp(buf + off, targets[t], tlen) == 0) {
                add_string_hit(out, base_vaddr + off, targets[t]);
            }
        }
    }
}

int elf_scan_gadgets(const char *path, ElfGadgetReport *out) {
    if (!path || path[0] == '\0' || !out) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return 0;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < (off_t)sizeof(Elf32_Ehdr) ||
        st.st_size > ELF_MAX_FILE_BYTES) {
        close(fd);
        return 0;
    }

    if (elf_version(EV_CURRENT) == EV_NONE) {
        close(fd);
        return 0;
    }

    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf || elf_kind(elf) != ELF_K_ELF) {
        if (elf) elf_end(elf);
        close(fd);
        return 0;
    }

    GElf_Ehdr ehdr;
    if (gelf_getehdr(elf, &ehdr) == NULL) {
        elf_end(elf);
        close(fd);
        return 0;
    }

    snprintf(out->arch, sizeof(out->arch), "%s", elf_arch_name(ehdr.e_machine));
    out->pie = (ehdr.e_type == ET_DYN) ? 1 : 0;
    int is_x86_64 = (ehdr.e_machine == EM_X86_64);
    int is_x86 = (ehdr.e_machine == EM_386);

    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        if (gelf_getshdr(scn, &shdr) == NULL) {
            continue;
        }
        if (shdr.sh_type != SHT_PROGBITS || !(shdr.sh_flags & SHF_ALLOC) ||
            shdr.sh_size == 0) {
            continue;
        }
        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data || !data->d_buf || data->d_size == 0) {
            continue;
        }

        const unsigned char *bytes = (const unsigned char *)data->d_buf;
        if (shdr.sh_flags & SHF_EXECINSTR) {
            scan_exec_section(bytes, data->d_size,
                              (unsigned long long)shdr.sh_addr, is_x86_64,
                              is_x86, out);
        } else {
            scan_rodata_strings(bytes, data->d_size,
                                (unsigned long long)shdr.sh_addr, out);
        }
    }

    elf_end(elf);
    close(fd);
    return 1;
}
