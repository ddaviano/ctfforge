#ifndef INGEST_H
#define INGEST_H
#include <stddef.h>

int download_file(const char *url, const char *output_path);

void get_filename_from_url(const char *url, char *output, size_t max_len);

int extract_archive(const char *archive_path, const char *dest_dir);

#endif
