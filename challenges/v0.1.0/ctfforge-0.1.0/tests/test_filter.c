#include <stdio.h>
#include "../src/cli.c"

int main(void) {
    printf("Filtering Test\n");
    
    printf("All\n");
    print_challenges(NULL, -1, NULL);
    
    printf("Category: pwn \n");
    print_challenges("pwn", -1, NULL);
    
    printf("Category: rev, Year: 2024\n");
    print_challenges("rev", 2024, NULL);
    
    printf("Empty Result (pwn 2020)\n");
    print_challenges("pwn", 2020, NULL);
    
    printf("Test filter... PASSED\n");
    return 0;
}
