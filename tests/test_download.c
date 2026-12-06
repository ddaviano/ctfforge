#include <stdio.h>
#include "../include/ingest.h"

int main(void) {
    printf("Mencoba download gambar dari internet...\n");
    
    const char *url = "https://avatars.githubusercontent.com/u/239426616?s=400&u=8bbeffafa59c613293ab47dbbb6cf3e6c2bc3ded&v=4";
    
    if (download_file(url, "test_tux.png")) {
        printf("[OK] Download BERHASIL! -> file 'test_tux.png'.\n");
    } else {
        printf("[x] Download GAGAL!\n");
    }
    return 0;
}
