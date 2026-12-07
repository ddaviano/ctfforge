#ifndef CTFFORGE_H
#define CTFFORGE_H

typedef enum {
  CATEGORY_UNKNOWN = 0,
  CATEGORY_PWN,
  CATEGORY_REV,
  CATEGORY_WEB,
  CATEGORY_CRYPTO,
  CATEGORY_FORENSICS,
  CATEGORY_MISC,
  CATEGORY_OSINT
} ChallengeCategory;

typedef enum {
  STATUS_TODO = 0,
  STATUS_IN_PROGRESS = 1,
  STATUS_SOLVED = 2
} ChallengeStatus;

typedef struct {
  unsigned int id;
  char *name;
  char *event;
  ChallengeCategory category;
  unsigned int year;
  char *path;
  ChallengeStatus status;
  char *notes;
  char *binary_path;
  char *elf_summary;
  char *flag;
  char *remote;
  char *flag_hash;
  unsigned int attempts;
} Challenge;

int ctfforge_cli(int argc, char *argv[]);
void print_help(void);

#endif
