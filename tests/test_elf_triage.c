#define _POSIX_C_SOURCE 200809L
#include "../include/elf_triage.h"
#include "../include/utils.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_analyze_self_binary(void) {
    ElfTriage info;
    assert(elf_analyze_file("build/ctfforge", &info) == 1);
    assert(info.is_elf == 1);
    assert(info.arch[0] != '\0');
    assert(strcmp(info.endian, "LE") == 0 || strcmp(info.endian, "BE") == 0);

    char summary[256];
    elf_format_summary(&info, summary, sizeof(summary));
    assert(strstr(summary, info.arch) != NULL);
    assert(strstr(summary, "RELRO") != NULL);
}

static void test_reject_non_and_corrupt_elf(const char *tmp_dir) {
    char txt_path[512];
    snprintf(txt_path, sizeof(txt_path), "%s/plain.txt", tmp_dir);
    FILE *fp = fopen(txt_path, "w");
    assert(fp != NULL);
    fputs("not an elf binary at all", fp);
    fclose(fp);

    ElfTriage info;
    assert(elf_analyze_file(txt_path, &info) == 0);
    assert(info.is_elf == 0);

    /* Truncated ELF magic */
    char bad_elf[512];
    snprintf(bad_elf, sizeof(bad_elf), "%s/bad.elf", tmp_dir);
    fp = fopen(bad_elf, "wb");
    assert(fp != NULL);
    fwrite("\x7f" "ELF\x02\x01\x01\x00garbage", 1, 15, fp);
    fclose(fp);
    assert(elf_analyze_file(bad_elf, &info) == 0);
}

static void test_find_binary_in_dir(const char *tmp_dir) {
    char sub[512];
    snprintf(sub, sizeof(sub), "%s/nested", tmp_dir);
    assert(mkdir(sub, 0750) == 0);

    /* Copy build/ctfforge into nested/chall */
    char dst[1024];
    snprintf(dst, sizeof(dst), "%s/chall", sub);
    FILE *in = fopen("build/ctfforge", "rb");
    assert(in != NULL);
    FILE *out = fopen(dst, "wb");
    assert(out != NULL);
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        assert(fwrite(buf, 1, n, out) == n);
    }
    fclose(in);
    fclose(out);

    char found[512];
    assert(elf_find_challenge_binary(tmp_dir, found, sizeof(found)) == 1);
    assert(strcmp(found, dst) == 0);

    /* Companion libc/ld/Dockerfile detection */
    char libc_f[512], ld_f[512], df_f[512];
    snprintf(libc_f, sizeof(libc_f), "%s/libc.so.6", tmp_dir);
    snprintf(ld_f, sizeof(ld_f), "%s/ld-linux-x86-64.so.2", tmp_dir);
    snprintf(df_f, sizeof(df_f), "%s/Dockerfile", tmp_dir);
    FILE *f1 = fopen(libc_f, "w");
    assert(f1 != NULL);
    fclose(f1);
    FILE *f2 = fopen(ld_f, "w");
    assert(f2 != NULL);
    fclose(f2);
    FILE *f3 = fopen(df_f, "w");
    assert(f3 != NULL);
    fclose(f3);

    char out_libc[512], out_ld[512];
    int has_df = 0;
    elf_find_companions(tmp_dir, out_libc, sizeof(out_libc), out_ld,
                        sizeof(out_ld), &has_df);
    assert(strcmp(out_libc, libc_f) == 0);
    assert(strcmp(out_ld, ld_f) == 0);
    assert(has_df == 1);
}

static void test_git_lfs_pointer_rejected(const char *tmp_dir) {
    char lfs_path[512];
    snprintf(lfs_path, sizeof(lfs_path), "%s/lfs_chall", tmp_dir);
    FILE *fp = fopen(lfs_path, "w");
    assert(fp != NULL);
    fputs("version https://git-lfs.github.com/spec/v1\n"
          "oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
          "size 16384\n",
          fp);
    fclose(fp);

    ElfTriage info;
    assert(elf_analyze_file(lfs_path, &info) == 0);
    assert(info.is_elf == 0);
}

static void test_ensure_executable(const char *tmp_dir) {
    char bin_path[512];
    snprintf(bin_path, sizeof(bin_path), "%s/non_exec_bin", tmp_dir);
    FILE *fp = fopen(bin_path, "w");
    assert(fp != NULL);
    fputs("dummy", fp);
    fclose(fp);

    assert(chmod(bin_path, 0644) == 0);
    struct stat st;
    assert(stat(bin_path, &st) == 0);
    assert((st.st_mode & S_IXUSR) == 0);

    assert(elf_ensure_executable(bin_path) == 1);
    assert(stat(bin_path, &st) == 0);
    assert((st.st_mode & S_IXUSR) != 0);
}

int main(void) {
    test_analyze_self_binary();

    char tmpl[] = "/tmp/cfelfXXXXXX";
    char *tmp_dir = mkdtemp(tmpl);
    assert(tmp_dir != NULL);

    test_reject_non_and_corrupt_elf(tmp_dir);
    test_find_binary_in_dir(tmp_dir);
    test_git_lfs_pointer_rejected(tmp_dir);
    test_ensure_executable(tmp_dir);

    assert(remove_dir_recursive(tmp_dir) == 0);
    ElfGadgetReport grep;
    assert(elf_scan_gadgets("build/ctfforge", &grep) == 1);
    assert(strcmp(grep.arch, "x86_64") == 0 || strcmp(grep.arch, "aarch64") == 0);
    assert(grep.gadget_count > 0);
    assert(grep.string_count > 0);

    int found_ret = 0;
    for (size_t i = 0; i < grep.gadget_count; i++) {
        if (strcmp(grep.gadgets[i].disasm, "ret") == 0) {
            found_ret = 1;
            break;
        }
    }
    assert(found_ret == 1);

    int found_bin_sh = 0;
    for (size_t i = 0; i < grep.string_count; i++) {
        if (strcmp(grep.strings[i].value, "/bin/sh") == 0) {
            found_bin_sh = 1;
            break;
        }
    }
    assert(found_bin_sh == 1);

    /* Non-ELF path must fail cleanly */
    assert(elf_scan_gadgets("/nonexistent/elf_path_xyz", &grep) == 0);
    printf("Test elf_triage... PASSED\n");
    return 0;
}
