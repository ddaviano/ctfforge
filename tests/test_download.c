#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../include/ingest.h"

int main(void) {
    printf("Mencoba download gambar dari internet...\n");
    
    const char *url = "https://avatars.githubusercontent.com/u/239426616?s=400&u=8bbeffafa59c613293ab47dbbb6cf3e6c2bc3ded&v=4";
    const char *out_file = "test_download_result.png";
    
    remove(out_file);
    
    int result = download_file(url, out_file);
    assert(result == 1);
    
    FILE *fp = fopen(out_file, "rb");
    assert(fp != NULL);
    
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fclose(fp);
    
    assert(size > 0);
    printf("[OK] Download berhasil, ukuran: %ld bytes\n", size);
    
    remove(out_file);
    
    printf("Test download... PASSED\n");
    return 0;
}
