#define _POSIX_C_SOURCE 200809L
#include "../include/cmd_add.h"
#include "../include/cmd_delete.h"
#include "../include/cmd_edit.h"
#include "../include/cmd_gadgets.h"
#include "../include/cmd_import.h"
#include "../include/cmd_inspect.h"
#include "../include/cmd_list.h"
#include "../include/cmd_note.h"
#include "../include/cmd_patch.h"
#include "../include/cmd_path.h"
#include "../include/cmd_run.h"
#include "../include/cmd_scan.h"
#include "../include/cmd_show.h"
#include "../include/cmd_solve.h"
#include "../include/cmd_stats.h"
#include "../include/cmd_template.h"
#include "../include/cmd_writeup.h"
#include "../include/cmd_tui.h"
#include "../include/ctfforge.h"
#include "../include/storage.h"
#include "../include/utils.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

void capture_stdout(void (*func)(void), char *buffer, size_t max_len) {
    FILE *fp = freopen("temp_out.txt", "w", stdout);
    if (!fp)
        return;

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

static void copy_file_bytes(const char *src, const char *dst, mode_t mode) {
    FILE *in = fopen(src, "rb");
    assert(in != NULL);
    FILE *out = fopen(dst, "wb");
    assert(out != NULL);
    char buf[4096];
    size_t nr;
    while ((nr = fread(buf, 1, sizeof(buf), in)) > 0) {
        assert(fwrite(buf, 1, nr, out) == nr);
    }
    fclose(in);
    fclose(out);
    assert(chmod(dst, mode) == 0);
}

static int find_system_linker_and_libc(char *out_ld, size_t ld_sz,
                                       char *out_libc, size_t libc_sz) {
    const char *lds[] = {
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/lib/ld-linux-aarch64.so.1",
        "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
    };
    const char *libcs[] = {
        "/lib64/libc.so.6",
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/libc.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
    };
    const char *found_ld = NULL;
    const char *found_libc = NULL;
    for (size_t i = 0; i < sizeof(lds) / sizeof(lds[0]); i++) {
        if (access(lds[i], R_OK) == 0) {
            found_ld = lds[i];
            break;
        }
    }
    for (size_t i = 0; i < sizeof(libcs) / sizeof(libcs[0]); i++) {
        if (access(libcs[i], R_OK) == 0) {
            found_libc = libcs[i];
            break;
        }
    }
    if (!found_ld || !found_libc) {
        return 0;
    }
    snprintf(out_ld, ld_sz, "%s", found_ld);
    snprintf(out_libc, libc_sz, "%s", found_libc);
    return 1;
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
    assert(strstr(out, "Simple XOR") == NULL);

    capture_stdout(run_list_a3, out, sizeof(out));
    assert(strstr(out, "Simple XOR") != NULL);
    assert(strstr(out, "Buffer Overflow") == NULL);

    char *a6[] = {"ctfforge", "list", "-c", "blockchain", NULL};
    assert(cmd_list(4, a6) == 1);

    char *a7[] = {"ctfforge", "list", "-y", "1999", NULL};
    assert(cmd_list(4, a7) == 1);

    /* Reject non-existent path in add and edit -p */
    char *bad_missing[] = {
        "ctfforge", "add",  "-n", "Missing",
        "-e",       "Ev",   "-c", "pwn",
        "-y",       "2024", "-p", "/tmp/ctfforge_definitely_missing_xyz123"};
    assert(cmd_add(12, bad_missing) == 1);

    char add_tmp[] = "/tmp/cfaddtestXXXXXX";
    assert(mkdtemp(add_tmp) != NULL);

    char *c1[] = {"ctfforge", "add", "-n", "Test Chal", "-e", "Test Ev",
                  "-c",       "pwn", "-y", "2023",      "-p", add_tmp};
    assert(cmd_add(12, c1) == 0);

    Challenge added_c1;
    assert(db_get_by_id(3, &added_c1) == 1);
    assert(added_c1.path[0] == '/');
    db_free_challenge(&added_c1);

    char *bad_edit_p[] = {"ctfforge", "edit", "-p",
                          "/tmp/ctfforge_definitely_missing_xyz123", "3"};
    assert(cmd_edit(5, bad_edit_p) == 1);

    char *c2[] = {"ctfforge", "show", "1"};
    assert(cmd_show(3, c2) == 0);

    /* Reject empty & control-char inputs in cmd_add */
    char *bad_empty[] = {"ctfforge", "add", "-n", "",     "-e", "Ev",
                         "-c",       "pwn", "-y", "2024", "-p", add_tmp};
    assert(cmd_add(12, bad_empty) == 1);

    char *bad_ctrl[] = {"ctfforge", "add", "-n", "Evil\x1b[31m", "-e", "Ev",
                        "-c",       "pwn", "-y", "2024",         "-p", add_tmp};
    assert(cmd_add(12, bad_ctrl) == 1);

    /* Reject path traversal in import URL before touching network */
    char *bad_imp[] = {"ctfforge", "import", "https://example.com/.."};
    assert(cmd_import(3, bad_imp) == 1);

    /* Sanitize terminal injection in list search output */
    char *esc_search[] = {"ctfforge", "list", "buf\x1b[31m", NULL};
    FILE *fp = freopen("temp_out.txt", "w", stdout);
    assert(fp != NULL);
    assert(cmd_list(3, esc_search) == 0);
    fflush(stdout);
    freopen("/dev/tty", "w", stdout);
    FILE *rfp = fopen("temp_out.txt", "r");
    assert(rfp != NULL);
    size_t nread = fread(out, 1, sizeof(out) - 1, rfp);
    out[nread] = '\0';
    fclose(rfp);
    remove("temp_out.txt");
    assert(strchr(out, '\x1b') == NULL);
    assert(strstr(out, "Search : buf[31m") != NULL);

    /* Test edit + solve with flag + flexible flag order + json output */
    char *ed[] = {"ctfforge", "edit", "--notes", "ret2win\"ok",
                  "-s",       "wip",  "-r",      "nc pwn.ctf.org 1337",
                  "1"};
    assert(cmd_edit(9, ed) == 0);

    char *sv[] = {"ctfforge", "solve", "-f", "CTF{pwned_123}", "1"};
    assert(cmd_solve(5, sv) == 0);

    char *lj[] = {"ctfforge", "list", "-s", "solved", "--json", NULL};
    fp = freopen("temp_out.txt", "w", stdout);
    assert(fp != NULL);
    assert(cmd_list(5, lj) == 0);
    fflush(stdout);
    freopen("/dev/tty", "w", stdout);
    rfp = fopen("temp_out.txt", "r");
    assert(rfp != NULL);
    nread = fread(out, 1, sizeof(out) - 1, rfp);
    out[nread] = '\0';
    fclose(rfp);
    remove("temp_out.txt");
    assert(strstr(out, "\"status\":\"solved\"") != NULL);
    assert(strstr(out, "\"notes\":\"ret2win\\\"ok\"") != NULL);
    assert(strstr(out, "\"flag\":\"CTF{pwned_123}\"") != NULL);
    assert(strstr(out, "\"remote\":\"nc pwn.ctf.org 1337\"") != NULL);

    /* Test show --json before id + stats */
    char *sj[] = {"ctfforge", "show", "--json", "1"};
    assert(cmd_show(4, sj) == 0);
    char *st[] = {"ctfforge", "stats", "--json"};
    fp = freopen("temp_out.txt", "w", stdout);
    assert(fp != NULL);
    assert(cmd_stats(3, st) == 0);
    fflush(stdout);
    freopen("/dev/tty", "w", stdout);
    rfp = fopen("temp_out.txt", "r");
    assert(rfp != NULL);
    nread = fread(out, 1, sizeof(out) - 1, rfp);
    out[nread] = '\0';
    fclose(rfp);
    remove("temp_out.txt");
    assert(strstr(out, "\"total\":3,\"solved\":1,\"wip\":0,\"todo\":2") !=
           NULL);
    assert(strstr(out, "\"with_flag\":1") != NULL);
    assert(strstr(out, "\"pwn\":{\"total\":2,\"solved\":1}") != NULL);
    assert(strstr(out, "\"rev\":{\"total\":1,\"solved\":0}") != NULL);

    /* Test path command */
    char *pa[] = {"ctfforge", "path", "1"};
    assert(cmd_path(3, pa) == 0);

    /* Test inspect + template on a real temp directory containing
     * build/ctfforge + libc */
    char cdir[] = "/tmp/cfclitempXXXXXX";
    char *dir = mkdtemp(cdir);
    assert(dir != NULL);
    char cbin[512];
    snprintf(cbin, sizeof(cbin), "%s/chall", dir);
    copy_file_bytes("build/ctfforge", cbin, 0755);

    char clibc[512];
    snprintf(clibc, sizeof(clibc), "%s/libc.so.6", dir);
    FILE *lfp = fopen(clibc, "w");
    assert(lfp != NULL);
    fclose(lfp);

    char *add_real[] = {"ctfforge", "add",      "-n", "RealBin",
                        "-e",       "LocalCTF", "-c", "pwn",
                        "-y",       "2026",     "-r", "pwn.ctf.org:31337",
                        "-p",       dir};
    assert(cmd_add(14, add_real) == 0);

    char *ins[] = {"ctfforge", "inspect", "4"};
    assert(cmd_inspect(3, ins) == 0);

    /* Filter by ELF summary */
    char *lx[] = {"ctfforge", "list", "-x", "RELRO", NULL};
    assert(cmd_list(4, lx) == 0);

    char *tpl[] = {"ctfforge", "template", "4"};
    assert(cmd_template(3, tpl) == 0);
    /* Second run without --force must refuse overwrite */
    assert(cmd_template(3, tpl) == 1);

    char solve_py[512], notes_md[512];
    snprintf(solve_py, sizeof(solve_py), "%s/solve.py", dir);
    snprintf(notes_md, sizeof(notes_md), "%s/notes.md", dir);
    assert(access(solve_py, F_OK) == 0);
    assert(access(notes_md, F_OK) == 0);

    /* Verify solve.py picked up remote host/port and libc */
    FILE *sfp = fopen(solve_py, "r");
    assert(sfp != NULL);
    nread = fread(out, 1, sizeof(out) - 1, sfp);
    out[nread] = '\0';
    fclose(sfp);
    assert(strstr(out, "HOST = 'pwn.ctf.org'") != NULL);
    assert(strstr(out, "PORT = 31337") != NULL);
    assert(strstr(out, "libc = ELF('./libc.so.6'") != NULL);

    /* Test cmd_note append + notes.md sync */
    char *nt1[] = {"ctfforge", "note", "4", "offset", "RIP", "=", "72"};
    assert(cmd_note(7, nt1) == 0);

    FILE *nfp = fopen(notes_md, "r");
    assert(nfp != NULL);
    nread = fread(out, 1, sizeof(out) - 1, nfp);
    out[nread] = '\0';
    fclose(nfp);
    assert(strstr(out, "offset RIP = 72") != NULL);

    /* delete --purge must refuse paths outside challenges/ */
    char *del_bad_purge[] = {"ctfforge", "delete", "--purge", "4"};
    assert(cmd_delete(4, del_bad_purge) == 1);

    /* delete without --purge succeeds */
    char *del_ok[] = {"ctfforge", "delete", "4"};
    assert(cmd_delete(3, del_ok) == 0);

    assert(remove_dir_recursive(dir) == 0);
    assert(remove_dir_recursive(add_tmp) == 0);

    /* --purge: tolak entri lama path relatif, symlink di tengah path, dan
     * izinkan path absolut sah di dalam challenges/ */
    char sandbox[] = "/tmp/cfpurgeXXXXXX";
    assert(mkdtemp(sandbox) != NULL);
    char oldcwd[1024];
    assert(getcwd(oldcwd, sizeof(oldcwd)) != NULL);
    assert(chdir(sandbox) == 0);
    assert(mkdir("challenges", 0700) == 0);
    assert(mkdir("challenges/other", 0700) == 0);
    assert(mkdir("challenges/legacy_rel", 0700) == 0);
    assert(mkdir("challenges/valid_abs", 0700) == 0);
    assert(mkdir("victim", 0700) == 0);
    assert(mkdir("victim/keep", 0700) == 0);
    assert(symlink("../victim", "challenges/link") == 0);

    char real_sandbox[512] = {0};
    assert(resolve_real_path(sandbox, real_sandbox, sizeof(real_sandbox)) == 1);

    char abs_link_keep[600], abs_link[600], abs_dot[600], abs_valid[600];
    snprintf(abs_link_keep, sizeof(abs_link_keep), "%s/challenges/link/keep",
             real_sandbox);
    snprintf(abs_link, sizeof(abs_link), "%s/challenges/link", real_sandbox);
    snprintf(abs_dot, sizeof(abs_dot), "%s/challenges/./other", real_sandbox);
    snprintf(abs_valid, sizeof(abs_valid), "%s/challenges/valid_abs",
             real_sandbox);

    const char *unsafe[] = {"challenges/legacy_rel", abs_link_keep, abs_link,
                            abs_dot};
    for (size_t i = 0; i < sizeof(unsafe) / sizeof(unsafe[0]); i++) {
        assert(db_insert("P", "E", CATEGORY_PWN, 2026, unsafe[i]) != 0);
        Challenge *all = NULL;
        int n = db_get_all(&all);
        assert(n > 0);
        unsigned int last = 0;
        for (int j = 0; j < n; j++) {
            if (all[j].id > last)
                last = all[j].id;
        }
        db_free_all(all, n);
        char idbuf[16];
        snprintf(idbuf, sizeof(idbuf), "%u", last);
        char *dp[] = {"ctfforge", "delete", "--purge", idbuf};
        assert(cmd_delete(4, dp) == 1);
        assert(access("victim/keep", F_OK) == 0);
        assert(access("challenges/other", F_OK) == 0);
        assert(access("challenges/legacy_rel", F_OK) == 0);
    }

    /* Valid absolute path under challenges/ must succeed with --purge */
    assert(db_insert("ValidAbs", "E", CATEGORY_PWN, 2026, abs_valid) == 1);
    {
        Challenge *all = NULL;
        int n = db_get_all(&all);
        unsigned int last = 0;
        for (int j = 0; j < n; j++) {
            if (all[j].id > last)
                last = all[j].id;
        }
        db_free_all(all, n);
        char idbuf[16];
        snprintf(idbuf, sizeof(idbuf), "%u", last);
        char *dp_ok[] = {"ctfforge", "delete", "--purge", idbuf};
        assert(cmd_delete(4, dp_ok) == 0);
        assert(access("challenges/valid_abs", F_OK) != 0);
    }

    assert(chdir(oldcwd) == 0);
    assert(remove_dir_recursive(sandbox) == 0);

    /* Test cmd_run, cmd_patch (including execution from challenge dir), and
     * cmd_scan */
    char v10dir[] = "/tmp/cfv10XXXXXX";
    assert(mkdtemp(v10dir) != NULL);

    char scan_root[512];
    char scan_sub1[512];
    char scan_sub2[512];
    snprintf(scan_root, sizeof(scan_root), "%s/archive", v10dir);
    snprintf(scan_sub1, sizeof(scan_sub1), "%s/archive/2025", v10dir);
    snprintf(scan_sub2, sizeof(scan_sub2), "%s/archive/2025/rev", v10dir);
    assert(mkdir(scan_root, 0700) == 0);
    assert(mkdir(scan_sub1, 0700) == 0);
    assert(mkdir(scan_sub2, 0700) == 0);

    /* Parent dir with only README.md must NOT be registered as a challenge */
    char readme_path[560];
    snprintf(readme_path, sizeof(readme_path), "%s/README.md", scan_root);
    FILE *rf = fopen(readme_path, "w");
    assert(rf != NULL);
    fputs("# Archive Index\n", rf);
    fclose(rf);

    char chall_dir[512];
    snprintf(chall_dir, sizeof(chall_dir), "%s/archive/2025/rev/crackme1",
             v10dir);
    assert(mkdir(chall_dir, 0700) == 0);

    /* Subfolder src/ inside challenge dir must NOT be registered separately */
    char chall_src_dir[560];
    snprintf(chall_src_dir, sizeof(chall_src_dir), "%s/src", chall_dir);
    assert(mkdir(chall_src_dir, 0700) == 0);
    char chall_src_file[600];
    snprintf(chall_src_file, sizeof(chall_src_file), "%s/main.c",
             chall_src_dir);
    FILE *sf = fopen(chall_src_file, "w");
    assert(sf != NULL);
    fputs("int main(void) { return 0; }\n", sf);
    fclose(sf);

    char scan_bin[560];
    snprintf(scan_bin, sizeof(scan_bin), "%s/crackme", chall_dir);
    copy_file_bytes("build/ctfforge", scan_bin, 0755);

    /* cmd_scan should discover crackme1 with category=rev and year=2025,
     * skipping README parent & src/ subfolder */
    char *sc_args[] = {"ctfforge", "scan", scan_root, "-e", "ArchiveCTF"};
    assert(cmd_scan(5, sc_args) == 0);

    /* Second scan must skip existing entry cleanly */
    assert(cmd_scan(5, sc_args) == 0);

    Challenge *all_after_scan = NULL;
    int total_sc = db_get_all(&all_after_scan);
    assert(total_sc > 0);
    unsigned int scanned_id = 0;
    for (int i = 0; i < total_sc; i++) {
        assert(strcmp(all_after_scan[i].name, "archive") != 0);
        assert(strcmp(all_after_scan[i].name, "src") != 0);
        if (strcmp(all_after_scan[i].name, "crackme1") == 0) {
            scanned_id = all_after_scan[i].id;
            assert(all_after_scan[i].category == CATEGORY_REV);
            assert(all_after_scan[i].year == 2025);
            assert(strcmp(all_after_scan[i].event, "ArchiveCTF") == 0);
            assert(all_after_scan[i].path[0] == '/');
            assert(all_after_scan[i].binary_path[0] == '/');
        }
    }
    db_free_all(all_after_scan, total_sc);
    assert(scanned_id > 0);

    char sid_buf[16];
    snprintf(sid_buf, sizeof(sid_buf), "%u", scanned_id);

    /* cmd_patch must fail cleanly when no libc/ld companion exists */
    char *pt_fail[] = {"ctfforge", "patch", sid_buf};
    assert(cmd_patch(3, pt_fail) == 1);

    /* If patchelf + host libc/ld are available, patch and execute binary from
     * inside chall_dir */
    char sys_ld[256] = {0}, sys_libc[256] = {0};
    if (access("/usr/bin/patchelf", X_OK) == 0 &&
        find_system_linker_and_libc(sys_ld, sizeof(sys_ld), sys_libc,
                                    sizeof(sys_libc))) {
        char fake_libc[560], fake_ld[560];
        snprintf(fake_libc, sizeof(fake_libc), "%s/libc.so.6", chall_dir);
        snprintf(fake_ld, sizeof(fake_ld), "%s/ld-linux-x86-64.so.2",
                 chall_dir);
        copy_file_bytes(sys_libc, fake_libc, 0755);
        copy_file_bytes(sys_ld, fake_ld, 0755);

        assert(cmd_patch(3, pt_fail) == 0);

        Challenge patched_chal;
        assert(db_get_by_id(scanned_id, &patched_chal) == 1);
        assert(strstr(patched_chal.binary_path, "_patched") != NULL);
        assert(access(patched_chal.binary_path, X_OK) == 0);

        /* Execute patched binary with CWD inside chall_dir to verify absolute
         * RPATH & interpreter */
        assert(chdir(chall_dir) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            execl(patched_chal.binary_path, patched_chal.binary_path, "--help",
                  (char *)NULL);
            _exit(127);
        }
        int wstatus = 0;
        assert(waitpid(pid, &wstatus, 0) == pid);
        assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
        assert(chdir(oldcwd) == 0);

        db_free_challenge(&patched_chal);
    }

    /* Test cmd_run with a minimal solve.py */
    char run_solve[560];
    snprintf(run_solve, sizeof(run_solve), "%s/solve.py", chall_dir);
    FILE *rs = fopen(run_solve, "w");
    assert(rs != NULL);
    fputs("import sys\nprint('RUN_OK', sys.argv[1:])\n", rs);
    fclose(rs);

    char *rn_local[] = {"ctfforge", "run", sid_buf};
    assert(cmd_run(3, rn_local) == 0);

    char *rn_remote[] = {"ctfforge", "run", sid_buf, "--remote"};
    assert(cmd_run(4, rn_remote) == 0);

    /* Reject conflicting --remote and --gdb flags */
    char *rn_conflict[] = {"ctfforge", "run", sid_buf, "--remote", "--gdb"};
    assert(cmd_run(5, rn_conflict) == 1);

    assert(remove_dir_recursive(v10dir) == 0);

    /* Test cmd_gadgets on build/ctfforge (normal + --json) */
    char *gd_ok[] = {"ctfforge", "gadgets", "build/ctfforge"};
    assert(cmd_gadgets(3, gd_ok) == 0);

    char *gd_json[] = {"ctfforge", "gadgets", "--json", "build/ctfforge"};
    fp = freopen("temp_out.txt", "w", stdout);
    assert(fp != NULL);
    assert(cmd_gadgets(4, gd_json) == 0);
    fflush(stdout);
    freopen("/dev/tty", "w", stdout);
    rfp = fopen("temp_out.txt", "r");
    assert(rfp != NULL);
    nread = fread(out, 1, sizeof(out) - 1, rfp);
    out[nread] = '\0';
    fclose(rfp);
    remove("temp_out.txt");
    assert(strstr(out, "\"gadgets\":[") != NULL);
    assert(strstr(out, "\"strings\":[") != NULL);
    assert(strstr(out, "/bin/sh") != NULL);

    char *gd_bad[] = {"ctfforge", "gadgets", "/tmp/definitely_missing_elf_xyz"};
    assert(cmd_gadgets(3, gd_bad) == 1);

    /* Test cmd_writeup (Jekyll front-matter, redaction, --force) */
    char wu_dir[] = "/tmp/cfwuXXXXXX";
    assert(mkdtemp(wu_dir) != NULL);

    char wu_notes[512];
    char wu_solve[512];
    char wu_out[512];
    snprintf(wu_notes, sizeof(wu_notes), "%s/notes.md", wu_dir);
    snprintf(wu_solve, sizeof(wu_solve), "%s/solve.py", wu_dir);
    snprintf(wu_out, sizeof(wu_out), "%s/post.md", wu_dir);

    FILE *wnf = fopen(wu_notes, "w");
    assert(wnf != NULL);
    fprintf(wnf, "- Found secret flag: CTF{super_secret_flag}\n");
    fclose(wnf);

    FILE *wsf = fopen(wu_solve, "w");
    assert(wsf != NULL);
    fprintf(wsf, "print('CTF{super_secret_flag}')\n");
    fclose(wsf);

    char *wu_add[] = {"ctfforge", "add",
                      "-n",       "Heap Note",
                      "-e",       "USM CTF",
                      "-c",       "pwn",
                      "-y",       "2026",
                      "-p",       wu_dir,
                      "-r",       "nc ctf.local 9001"};
    assert(cmd_add(14, wu_add) == 0);

    unsigned int wu_id = 0;
    for (unsigned int cand = 1; cand < 100; cand++) {
        Challenge tmp;
        if (db_get_by_id(cand, &tmp) == 1) {
            if (strcmp(tmp.name, "Heap Note") == 0) {
                wu_id = cand;
            }
            db_free_challenge(&tmp);
        }
    }
    assert(wu_id > 0);

    char wu_id_str[32];
    snprintf(wu_id_str, sizeof(wu_id_str), "%u", wu_id);

    char *wu_solve_cmd[] = {"ctfforge", "solve", wu_id_str, "-f",
                            "CTF{super_secret_flag}"};
    assert(cmd_solve(5, wu_solve_cmd) == 0);

    char *wu_cmd[] = {"ctfforge", "writeup", wu_id_str, "-o", wu_out};
    assert(cmd_writeup(5, wu_cmd) == 0);
    /* Second run without --force must fail */
    assert(cmd_writeup(5, wu_cmd) == 1);

    char *wu_cmd_force[] = {"ctfforge", "writeup", wu_id_str,
                            "-o",       wu_out,    "--force"};
    assert(cmd_writeup(6, wu_cmd_force) == 0);

    rfp = fopen(wu_out, "r");
    assert(rfp != NULL);
    nread = fread(out, 1, sizeof(out) - 1, rfp);
    out[nread] = '\0';
    fclose(rfp);

    assert(strstr(out, "layout: post") != NULL);
    assert(strstr(out, "Writeup: Heap Note (USM CTF 2026)") != NULL);
    assert(strstr(out, "<REDACTED>") != NULL);
    assert(strstr(out, "CTF{super_secret_flag}") == NULL);

    remove(wu_out);
    remove(wu_solve);
    remove(wu_notes);
    rmdir(wu_dir);

    /* Test cmd_tui rejects extra arguments cleanly */
    char *tui_bad[] = {"ctfforge", "tui", "extra"};
    assert(cmd_tui(3, tui_bad) == 1);

    char *run_no_docker[] = {"ctfforge", "run", "--docker", "6"};
    assert(cmd_run(4, run_no_docker) == 1);

    db_close();

    Challenge *err_chals = NULL;
    assert(db_get_all(&err_chals) == -1);
    assert(err_chals == NULL);

    printf("Test cli... PASSED\n");
    return 0;
}
