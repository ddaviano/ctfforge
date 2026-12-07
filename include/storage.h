#ifndef STORAGE_H
#define STORAGE_H
#include "ctfforge.h"

int db_init(const char *filename);

void db_close(void);

int db_get_all(Challenge **out_challenges);

int db_get_by_id(unsigned int id, Challenge *out_challenge);

int db_insert(const char *name, const char *event, int category, int year,
              const char *path);

int db_insert_ex(const Challenge *challenge);

int db_update(const Challenge *challenge);

int db_delete(unsigned int id);

void db_free_challenge(Challenge *challenge);

void db_free_all(Challenge *challenges, int count);

#endif // !STORAGE_H
