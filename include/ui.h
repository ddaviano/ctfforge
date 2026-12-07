#ifndef UI_H
#define UI_H

#include "ctfforge.h"

int ui_use_color(void);

void ui_header(const char *title, const char *meta);
void ui_section(const char *title);
void ui_kv(const char *key, const char *val, int tone);
void ui_kv_pair(const char *k1, const char *v1, int t1,
                const char *k2, const char *v2, int t2);

void ui_status_pill(ChallengeStatus status);
void ui_category_text(ChallengeCategory cat);
void ui_progress_bar(int solved, int total, int width);

void ui_ok(const char *fmt, ...);
void ui_info(const char *fmt, ...);
void ui_warn(const char *fmt, ...);
void ui_err(const char *fmt, ...);

#endif
