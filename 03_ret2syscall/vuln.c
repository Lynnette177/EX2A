// ret2syscall  (Experiment 2A - basic ROP #3)
// Vulnerability: gets() stack overflow in main(), NX enabled, statically linked.
// Exploit: build an execve("/bin/sh") syscall with ROP gadgets (no system, no shellcode).
#include <stdio.h>
#include <stdlib.h>

char *shell = "/bin/sh";

int main(void)
{
    setvbuf(stdout, 0LL, 2, 0LL);
    setvbuf(stdin, 0LL, 1, 0LL);

    char buf[100];

    printf("This time, no system() and NO SHELLCODE!!!\n");
    printf("What do you plan to do?\n");
    gets(buf);

    return 0;
}
