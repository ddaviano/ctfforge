#ifndef CTFFORGE_H
#define CTFFORGE_H

typedef enum {
  CATEGORY_UNKNOWN = 0,
  CATEGORY_PWN,
  CATEGORY_REV
} ChallengeCategory;

typedef struct {
  unsigned int id;
  char *name;
  char *event;
  ChallengeCategory category;
  unsigned int year;
  char *path;
} Challenge;

int ctfforge_cli(int argc, char *argv[]);
void print_help(void);

#endif
