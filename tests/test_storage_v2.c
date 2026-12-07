#define _POSIX_C_SOURCE 200809L
#include "../include/storage.h"
#include <assert.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_v1_to_v3_migration(void) {
    char db_path[] = "/tmp/cf_mig1_XXXXXX";
    int fd = mkstemp(db_path);
    assert(fd >= 0);
    close(fd);

    /* Create a genuine v1 schema database fixture */
    sqlite3 *raw = NULL;
    assert(sqlite3_open(db_path, &raw) == SQLITE_OK);
    const char *v1_sql =
        "CREATE TABLE challenges ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "name TEXT NOT NULL,"
        "event TEXT NOT NULL,"
        "category INTEGER NOT NULL,"
        "year INTEGER NOT NULL,"
        "path TEXT NOT NULL UNIQUE"
        ");"
        "INSERT INTO challenges (name, event, category, year, path) "
        "VALUES ('Legacy Chal', 'OldCTF', 1, 2023, 'challenges/legacy');"
        "PRAGMA user_version = 1;";
    assert(sqlite3_exec(raw, v1_sql, 0, 0, NULL) == SQLITE_OK);
    sqlite3_close(raw);

    /* Open via db_init -> must migrate v1 -> v3 seamlessly */
    assert(db_init(db_path) == 1);

    Challenge c;
    assert(db_get_by_id(1, &c) == 1);
    assert(strcmp(c.name, "Legacy Chal") == 0);
    assert(strcmp(c.event, "OldCTF") == 0);
    assert(c.category == CATEGORY_PWN);
    assert(c.year == 2023);
    assert(c.status == STATUS_TODO);
    assert(strcmp(c.notes, "") == 0);
    assert(strcmp(c.binary_path, "") == 0);
    assert(strcmp(c.elf_summary, "") == 0);
    assert(strcmp(c.flag, "") == 0);
    assert(strcmp(c.remote, "") == 0);
    db_free_challenge(&c);

    /* Update + duplicate path check + delete */
    assert(db_insert("Second", "NewCTF", CATEGORY_REV, 2025,
                     "challenges/second") == 1);

    Challenge dup = {
        .id = 1,
        .name = "Legacy Updated",
        .event = "OldCTF",
        .category = CATEGORY_PWN,
        .year = 2024,
        .path = "challenges/second",
        .status = STATUS_SOLVED,
        .notes = "done",
        .binary_path = "",
        .elf_summary = "",
        .flag = "",
        .remote = "",
    };
    assert(db_update(&dup) == -2);

    Challenge upd = {
        .id = 1,
        .name = "Legacy Updated",
        .event = "OldCTF",
        .category = CATEGORY_PWN,
        .year = 2024,
        .path = "challenges/legacy",
        .status = STATUS_SOLVED,
        .notes = "got shell",
        .binary_path = "challenges/legacy/bin",
        .elf_summary = "x86_64/LE | PIE",
        .flag = "CTF{v3_migrated}",
        .remote = "pwn.ctf.org:1337",
    };
    assert(db_update(&upd) == 1);

    assert(db_get_by_id(1, &c) == 1);
    assert(strcmp(c.name, "Legacy Updated") == 0);
    assert(c.status == STATUS_SOLVED);
    assert(strcmp(c.notes, "got shell") == 0);
    assert(strcmp(c.binary_path, "challenges/legacy/bin") == 0);
    assert(strcmp(c.elf_summary, "x86_64/LE | PIE") == 0);
    assert(strcmp(c.flag, "CTF{v3_migrated}") == 0);
    assert(strcmp(c.remote, "pwn.ctf.org:1337") == 0);
    db_free_challenge(&c);

    assert(db_delete(999) == 0);
    assert(db_delete(1) == 1);
    assert(db_get_by_id(1, &c) == 0);

    db_close();
    remove(db_path);
}

static void test_v2_to_v3_migration(void) {
    char db_path[] = "/tmp/cf_mig2_XXXXXX";
    int fd = mkstemp(db_path);
    assert(fd >= 0);
    close(fd);

    sqlite3 *raw = NULL;
    assert(sqlite3_open(db_path, &raw) == SQLITE_OK);
    const char *v2_sql =
        "CREATE TABLE challenges ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "name TEXT NOT NULL,"
        "event TEXT NOT NULL,"
        "category INTEGER NOT NULL,"
        "year INTEGER NOT NULL,"
        "path TEXT NOT NULL UNIQUE,"
        "status INTEGER NOT NULL DEFAULT 0,"
        "notes TEXT NOT NULL DEFAULT '',"
        "binary_path TEXT NOT NULL DEFAULT '',"
        "elf_summary TEXT NOT NULL DEFAULT ''"
        ");"
        "INSERT INTO challenges (name, event, category, year, path, status) "
        "VALUES ('V2 Chal', 'MidCTF', 2, 2025, 'challenges/v2', 1);"
        "PRAGMA user_version = 2;";
    assert(sqlite3_exec(raw, v2_sql, 0, 0, NULL) == SQLITE_OK);
    sqlite3_close(raw);

    assert(db_init(db_path) == 1);
    Challenge c;
    assert(db_get_by_id(1, &c) == 1);
    assert(c.status == STATUS_IN_PROGRESS);
    assert(strcmp(c.flag, "") == 0);
    assert(strcmp(c.remote, "") == 0);
    db_free_challenge(&c);

    db_close();
    remove(db_path);
}

int main(void) {
    test_v1_to_v3_migration();
    test_v2_to_v3_migration();
    printf("Test storage_v2... PASSED\n");
    return 0;
}
