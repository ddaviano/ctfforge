#define _POSIX_C_SOURCE 200809L
#include "../include/storage.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static sqlite3 *db = NULL;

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
        const char *sql = "CREATE TABLE IF NOT EXISTS challenges ("
                          "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                          "name TEXT NOT NULL,"
                          "event TEXT NOT NULL,"
                          "category INTEGER NOT NULL,"
                          "year INTEGER NOT NULL,"
                          "path TEXT NOT NULL UNIQUE"
                          ");"
                          "PRAGMA user_version = 1;";

        char *err_msg = NULL;
        if (sqlite3_exec(db, sql, 0, 0, &err_msg) != SQLITE_OK) {
            fprintf(stderr, "SQL error on migration: %s\n", err_msg);
            sqlite3_free(err_msg);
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

int db_get_all(Challenge **out_challenges) {
    sqlite3_stmt *stmt;
    const char *sql =
        "SELECT id, name, event, category, year, path FROM challenges;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return 0;

    int count = 0;
    int capacity = 10;
    Challenge *arr = malloc(capacity * sizeof(Challenge));
    if (!arr)
        return 0;

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        if (count >= capacity) {
            capacity *= 2;
            Challenge *new_arr = realloc(arr, capacity * sizeof(Challenge));
            if (!new_arr) {
                db_free_all(arr, count);
                sqlite3_finalize(stmt);
                return 0;
            }
            arr = new_arr;
        }

        arr[count].id = sqlite3_column_int(stmt, 0);

        const char *n = (const char *)sqlite3_column_text(stmt, 1);
        const char *e = (const char *)sqlite3_column_text(stmt, 2);
        const char *p = (const char *)sqlite3_column_text(stmt, 5);

        arr[count].name = n ? strdup(n) : strdup("(null)");
        arr[count].event = e ? strdup(e) : strdup("(null)");
        arr[count].path = p ? strdup(p) : strdup("(null)");

        arr[count].category = (ChallengeCategory)sqlite3_column_int(stmt, 3);
        arr[count].year = sqlite3_column_int(stmt, 4);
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

void db_free_all(Challenge *challenges, int count) {
    if (!challenges)
        return;
    for (int i = 0; i < count; i++) {
        free(challenges[i].name);
        free(challenges[i].event);
        free(challenges[i].path);
    }
    free(challenges);
}

int db_insert(const char *name, const char *event, int category, int year,
              const char *path) {
    sqlite3_stmt *stmt;

    const char *check_sql = "SELECT id FROM challenges WHERE path = ?;";

    if (sqlite3_prepare_v2(db, check_sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_text(stmt, 1, path, -1, SQLITE_STATIC);

    if (sqlite3_step(stmt) == SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return 0; // Duplikat
    }

    sqlite3_finalize(stmt);

    const char *sql = "INSERT INTO challenges (name, event, category, year, "
                      "path) VALUES (?, ?, ?, ?, ?);";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;

    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, event, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, category);
    sqlite3_bind_int(stmt, 4, year);
    sqlite3_bind_text(stmt, 5, path, -1, SQLITE_STATIC);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return (rc == SQLITE_DONE) ? 1 : -1;
}
