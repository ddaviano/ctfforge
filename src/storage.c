#define _POSIX_C_SOURCE 200809L
#include "../include/storage.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static sqlite3 *db = NULL;

static int exec_migration(const char *sql) {
    char *err_msg = NULL;
    if (sqlite3_exec(db, sql, 0, 0, &err_msg) != SQLITE_OK) {
        fprintf(stderr, "SQL error on migration: %s\n", err_msg);
        sqlite3_free(err_msg);
        return 0;
    }
    return 1;
}

static int populate_challenge(sqlite3_stmt *stmt, Challenge *c) {
    memset(c, 0, sizeof(*c));
    c->id = (unsigned int)sqlite3_column_int(stmt, 0);

    const char *n = (const char *)sqlite3_column_text(stmt, 1);
    const char *e = (const char *)sqlite3_column_text(stmt, 2);
    const char *p = (const char *)sqlite3_column_text(stmt, 5);
    const char *notes = (const char *)sqlite3_column_text(stmt, 7);
    const char *bin = (const char *)sqlite3_column_text(stmt, 8);
    const char *elf = (const char *)sqlite3_column_text(stmt, 9);
    const char *flag = (const char *)sqlite3_column_text(stmt, 10);
    const char *remote = (const char *)sqlite3_column_text(stmt, 11);
    const char *flag_hash = (const char *)sqlite3_column_text(stmt, 12);

    c->name = strdup(n ? n : "(null)");
    c->event = strdup(e ? e : "(null)");
    c->path = strdup(p ? p : "(null)");
    c->notes = strdup(notes ? notes : "");
    c->binary_path = strdup(bin ? bin : "");
    c->elf_summary = strdup(elf ? elf : "");
    c->flag = strdup(flag ? flag : "");
    c->remote = strdup(remote ? remote : "");
    c->flag_hash = strdup(flag_hash ? flag_hash : "");

    if (!c->name || !c->event || !c->path || !c->notes || !c->binary_path ||
        !c->elf_summary || !c->flag || !c->remote || !c->flag_hash) {
        db_free_challenge(c);
        return 0;
    }

    c->category = (ChallengeCategory)sqlite3_column_int(stmt, 3);
    c->year = (unsigned int)sqlite3_column_int(stmt, 4);
    int raw_status = sqlite3_column_int(stmt, 6);
    if (raw_status < STATUS_TODO || raw_status > STATUS_SOLVED) {
        raw_status = STATUS_TODO;
    }
    c->status = (ChallengeStatus)raw_status;
    c->attempts = (unsigned int)sqlite3_column_int(stmt, 13);
    return 1;
}

int db_init(const char *filename) {
    if (sqlite3_open(filename, &db) != SQLITE_OK) {
        fprintf(stderr, "Cannot open database: %s\n", sqlite3_errmsg(db));
        sqlite3_close(db);
        db = NULL;
        return 0;
    }

    int current_version = 0;
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(db, "PRAGMA user_version;", -1, &stmt, NULL) ==
        SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            current_version = sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }

    if (current_version == 0) {
        const char *sql =
            "CREATE TABLE IF NOT EXISTS challenges ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "name TEXT NOT NULL,"
            "event TEXT NOT NULL,"
            "category INTEGER NOT NULL,"
            "year INTEGER NOT NULL,"
            "path TEXT NOT NULL UNIQUE,"
            "status INTEGER NOT NULL DEFAULT 0,"
            "notes TEXT NOT NULL DEFAULT '',"
            "binary_path TEXT NOT NULL DEFAULT '',"
            "elf_summary TEXT NOT NULL DEFAULT '',"
            "flag TEXT NOT NULL DEFAULT '',"
            "remote TEXT NOT NULL DEFAULT '',"
            "flag_hash TEXT NOT NULL DEFAULT '',"
            "attempts INTEGER NOT NULL DEFAULT 0"
            ");"
            "PRAGMA user_version = 4;";

        if (!exec_migration(sql)) {
            sqlite3_close(db);
            db = NULL;
            return 0;
        }
        return 1;
    }

    if (current_version == 1) {
        const char *sql =
            "BEGIN IMMEDIATE;"
            "ALTER TABLE challenges ADD COLUMN status INTEGER NOT NULL DEFAULT 0;"
            "ALTER TABLE challenges ADD COLUMN notes TEXT NOT NULL DEFAULT '';"
            "ALTER TABLE challenges ADD COLUMN binary_path TEXT NOT NULL DEFAULT '';"
            "ALTER TABLE challenges ADD COLUMN elf_summary TEXT NOT NULL DEFAULT '';"
            "PRAGMA user_version = 2;"
            "COMMIT;";

        if (!exec_migration(sql)) {
            sqlite3_exec(db, "ROLLBACK;", 0, 0, NULL);
            sqlite3_close(db);
            db = NULL;
            return 0;
        }
        current_version = 2;
    }

    if (current_version == 2) {
        const char *sql =
            "BEGIN IMMEDIATE;"
            "ALTER TABLE challenges ADD COLUMN flag TEXT NOT NULL DEFAULT '';"
            "ALTER TABLE challenges ADD COLUMN remote TEXT NOT NULL DEFAULT '';"
            "PRAGMA user_version = 3;"
            "COMMIT;";

        if (!exec_migration(sql)) {
            sqlite3_exec(db, "ROLLBACK;", 0, 0, NULL);
            sqlite3_close(db);
            db = NULL;
            return 0;
        }
        current_version = 3;
    }

    if (current_version == 3) {
        const char *sql =
            "BEGIN IMMEDIATE;"
            "ALTER TABLE challenges ADD COLUMN flag_hash TEXT NOT NULL DEFAULT '';"
            "ALTER TABLE challenges ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;"
            "PRAGMA user_version = 4;"
            "COMMIT;";

        if (!exec_migration(sql)) {
            sqlite3_exec(db, "ROLLBACK;", 0, 0, NULL);
            sqlite3_close(db);
            db = NULL;
            return 0;
        }
    }

    return 1;
}

void db_close(void) {
    if (db) {
        sqlite3_close(db);
        db = NULL;
    }
}

void db_free_challenge(Challenge *challenge) {
    if (!challenge) {
        return;
    }

    free(challenge->name);
    free(challenge->event);
    free(challenge->path);
    free(challenge->notes);
    free(challenge->binary_path);
    free(challenge->elf_summary);
    free(challenge->flag);
    free(challenge->remote);
    free(challenge->flag_hash);
    memset(challenge, 0, sizeof(*challenge));
}

void db_free_all(Challenge *challenges, int count) {
    if (!challenges)
        return;
    for (int i = 0; i < count; i++) {
        db_free_challenge(&challenges[i]);
    }
    free(challenges);
}

#define SELECT_CHAL_COLS                                                       \
    "SELECT id, name, event, category, year, path, status, notes, "            \
    "binary_path, elf_summary, flag, remote, flag_hash, attempts FROM challenges"

int db_get_all(Challenge **out_challenges) {
    if (out_challenges) {
        *out_challenges = NULL;
    }
    if (!db || !out_challenges) {
        return -1;
    }

    sqlite3_stmt *stmt;
    const char *sql = SELECT_CHAL_COLS " ORDER BY id ASC;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;

    int count = 0;
    int capacity = 10;
    Challenge *arr = malloc((size_t)capacity * sizeof(Challenge));
    if (!arr) {
        sqlite3_finalize(stmt);
        return -1;
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        if (count >= capacity) {
            capacity *= 2;
            Challenge *new_arr =
                realloc(arr, (size_t)capacity * sizeof(Challenge));
            if (!new_arr) {
                db_free_all(arr, count);
                sqlite3_finalize(stmt);
                return -1;
            }
            arr = new_arr;
        }

        if (!populate_challenge(stmt, &arr[count])) {
            db_free_all(arr, count);
            sqlite3_finalize(stmt);
            return -1;
        }
        count++;
    }
    sqlite3_finalize(stmt);

    if (count == 0) {
        free(arr);
        *out_challenges = NULL;
    } else {
        *out_challenges = arr;
    }
    return count;
}

int db_get_by_id(unsigned int id, Challenge *out_challenge) {
    if (!db || !out_challenge) {
        return -1;
    }
    memset(out_challenge, 0, sizeof(*out_challenge));

    sqlite3_stmt *stmt;
    const char *sql = SELECT_CHAL_COLS " WHERE id = ?;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int(stmt, 1, (int)id);

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        int ok = populate_challenge(stmt, out_challenge);
        sqlite3_finalize(stmt);
        return ok ? 1 : -1;
    }
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_insert_ex(const Challenge *c) {
    if (!db || !c || !c->name || !c->event || !c->path) {
        return -1;
    }

    sqlite3_stmt *stmt;
    const char *check_sql = "SELECT id FROM challenges WHERE path = ?;";

    if (sqlite3_prepare_v2(db, check_sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_text(stmt, 1, c->path, -1, SQLITE_STATIC);

    if (sqlite3_step(stmt) == SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);

    const char *sql =
        "INSERT INTO challenges (name, event, category, year, path, status, "
        "notes, binary_path, elf_summary, flag, remote, flag_hash, attempts) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;

    sqlite3_bind_text(stmt, 1, c->name, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, c->event, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, (int)c->category);
    sqlite3_bind_int(stmt, 4, (int)c->year);
    sqlite3_bind_text(stmt, 5, c->path, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 6, (int)c->status);
    sqlite3_bind_text(stmt, 7, c->notes ? c->notes : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 8, c->binary_path ? c->binary_path : "", -1,
                      SQLITE_STATIC);
    sqlite3_bind_text(stmt, 9, c->elf_summary ? c->elf_summary : "", -1,
                      SQLITE_STATIC);
    sqlite3_bind_text(stmt, 10, c->flag ? c->flag : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 11, c->remote ? c->remote : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 12, c->flag_hash ? c->flag_hash : "", -1,
                      SQLITE_STATIC);
    sqlite3_bind_int(stmt, 13, (int)c->attempts);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return (rc == SQLITE_DONE) ? 1 : -1;
}

int db_insert(const char *name, const char *event, int category, int year,
              const char *path) {
    Challenge c = {
        .name = (char *)name,
        .event = (char *)event,
        .category = (ChallengeCategory)category,
        .year = (unsigned int)year,
        .path = (char *)path,
        .status = STATUS_TODO,
        .notes = "",
        .binary_path = "",
        .elf_summary = "",
        .flag = "",
        .remote = "",
    };
    return db_insert_ex(&c);
}

int db_update(const Challenge *c) {
    if (!db || !c || !c->name || !c->event || !c->path) {
        return -1;
    }

    sqlite3_stmt *stmt;
    const char *check_sql =
        "SELECT id FROM challenges WHERE path = ? AND id != ?;";
    if (sqlite3_prepare_v2(db, check_sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, c->path, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, (int)c->id);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return -2;
    }
    sqlite3_finalize(stmt);

    const char *sql =
        "UPDATE challenges SET name = ?, event = ?, category = ?, year = ?, "
        "path = ?, status = ?, notes = ?, binary_path = ?, elf_summary = ?, "
        "flag = ?, remote = ?, flag_hash = ?, attempts = ? WHERE id = ?;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }

    sqlite3_bind_text(stmt, 1, c->name, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, c->event, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, (int)c->category);
    sqlite3_bind_int(stmt, 4, (int)c->year);
    sqlite3_bind_text(stmt, 5, c->path, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 6, (int)c->status);
    sqlite3_bind_text(stmt, 7, c->notes ? c->notes : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 8, c->binary_path ? c->binary_path : "", -1,
                      SQLITE_STATIC);
    sqlite3_bind_text(stmt, 9, c->elf_summary ? c->elf_summary : "", -1,
                      SQLITE_STATIC);
    sqlite3_bind_text(stmt, 10, c->flag ? c->flag : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 11, c->remote ? c->remote : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 12, c->flag_hash ? c->flag_hash : "", -1,
                      SQLITE_STATIC);
    sqlite3_bind_int(stmt, 13, (int)c->attempts);
    sqlite3_bind_int(stmt, 14, (int)c->id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    return (sqlite3_changes(db) > 0) ? 1 : 0;
}

int db_delete(unsigned int id) {
    if (!db) {
        return -1;
    }

    sqlite3_stmt *stmt;
    const char *sql = "DELETE FROM challenges WHERE id = ?;";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int(stmt, 1, (int)id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    return (sqlite3_changes(db) > 0) ? 1 : 0;
}
