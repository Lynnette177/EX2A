// ret2libc3  (Experiment 2A - basic ROP #6)
// Vulnerability: gets() stack overflow in main(), NX enabled.
// Exploit: no system@plt and no "/bin/sh" string; leak libc base address via
//          puts(GOT[__libc_start_main]), then call system("/bin/sh") in libc.
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

char buf2[100];

void secure(void)
{
    int secretcode, input;
    srand(time(NULL));

    secretcode = rand();
    scanf("%d", &input);
    if(input == secretcode)
        puts("no_shell_QQ");
}

int main(void)
{
    setvbuf(stdout, 0LL, 2, 0LL);
    setvbuf(stdin, 0LL, 1, 0LL);

    char buf1[100];

    printf("No surprise anymore, system disappeard QQ.\n");
    printf("Can you find it !?");
    gets(buf1);

    return 0;
}
