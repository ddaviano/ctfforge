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
        return 0;
    }

    const char *sql = 
        "CREATE TABLE IF NOT EXISTS challenges ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "name TEXT NOT NULL,"
        "event TEXT NOT NULL,"
        "category INTEGER NOT NULL,"
        "year INTEGER NOT NULL,"
        "path TEXT NOT NULL"
        ");";

    char *err_msg = NULL;
    if (sqlite3_exec(db, sql, 0, 0, &err_msg) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", err_msg);
        sqlite3_free(err_msg);
        return 0;
    }
    return 1;
}

void db_close(void) {
    if (db) sqlite3_close(db);
}

void db_seed_if_empty(void) {
    sqlite3_stmt *stmt;
    sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM challenges;", -1, &stmt, NULL);
    int count = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);

    if (count > 0) return; // Udah ada isinya, skip

    // Kalau kosong, masukin 3 data awal
    const char *insert_sql = 
        "INSERT INTO challenges (name, event, category, year, path) VALUES "
        "('Buffer Overflow 1', 'picoCTF', 1, 2025, 'picoCTF/buffer-overflow-1'),"
        "('Simple XOR', 'CTF Example', 2, 2024, 'example/simple-xor'),"
        "('Stack Smash', 'CTF Example', 1, 2025, 'example/stack-smash');";
    
    sqlite3_exec(db, insert_sql, 0, 0, NULL);
}

int db_get_all(Challenge **out_challenges) {
    sqlite3_stmt *stmt;
    const char *sql = "SELECT id, name, event, category, year, path FROM challenges;";
    
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;

    int count = 0;
    int capacity = 10;
    Challenge *arr = malloc(capacity * sizeof(Challenge));

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        if (count >= capacity) {
            capacity *= 2;
            arr = realloc(arr, capacity * sizeof(Challenge));
        }

        arr[count].id = sqlite3_column_int(stmt, 0);
        arr[count].name = strdup((const char *)sqlite3_column_text(stmt, 1));
        arr[count].event = strdup((const char *)sqlite3_column_text(stmt, 2));
        arr[count].category = (ChallengeCategory)sqlite3_column_int(stmt, 3);
        arr[count].year = sqlite3_column_int(stmt, 4);
        arr[count].path = strdup((const char *)sqlite3_column_text(stmt, 5));
        count++;
    }
    sqlite3_finalize(stmt);

    *out_challenges = arr;
    return count;
}

void db_free_all(Challenge *challenges, int count) {
    for (int i = 0; i < count; i++) {
        free(challenges[i].name);
        free(challenges[i].event);
        free(challenges[i].path);
    }
    free(challenges);
}

int db_insert(const char *name, const char *event, int category, int year, const char *path) {
    sqlite3_stmt *stmt;

    const char *check_sql = "SELECT id FROM challenges WHERE path = ?;";

    if (sqlite3_prepare_v2(db, check_sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, path, -1, SQLITE_STATIC);

    if (sqlite3_step(stmt) == SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return 0;
    }

    sqlite3_finalize(stmt);

    const char *sql = "INSERT INTO challenges (name, event, category, year, path) VALUES (?, ?, ?, ?, ?);";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;

    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, event, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, category);
    sqlite3_bind_int(stmt, 4, year);
    sqlite3_bind_text(stmt, 5, path, -1, SQLITE_STATIC);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return rc == SQLITE_DONE;
}
