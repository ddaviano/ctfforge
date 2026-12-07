#ifndef INGEST_H
#define INGEST_H
#include <stddef.h>

#define INGEST_MAX_DOWNLOAD_BYTES (100ULL * 1024ULL * 1024ULL)
#define INGEST_MAX_EXTRACT_TOTAL_BYTES (256ULL * 1024ULL * 1024ULL)
#define INGEST_MAX_EXTRACT_FILE_BYTES (100ULL * 1024ULL * 1024ULL)
#define INGEST_MAX_EXTRACT_ENTRIES 1000

int download_file(const char *url, const char *output_path);

void get_filename_from_url(const char *url, char *output, size_t max_len);

int extract_archive(const char *archive_path, const char *dest_dir);

#endif
