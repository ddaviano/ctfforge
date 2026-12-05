#ifndef STORAGE_H
#define STORAGE_H
#include "ctfforge.h"

int db_init(const char *filename);

void db_close(void);

void db_seed_if_empty(void);

int db_get_all(Challenge **out_challenges);

int db_insert(const char *name, const char *event, int category, int year, const char *path);

void db_free_all(Challenge *challenges, int count);

#endif // !STORAGE_H
