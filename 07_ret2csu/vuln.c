// ret2csu  (Experiment 2A - medium ROP, hitcon 2016 level5)
// Vulnerability: read() writes 512 bytes into a 128-byte buffer (64-bit).
// Exploit: use the __libc_csu_init gadget (ret2csu) to leak libc, then call
//          execve("/bin/sh") without any pop-rdi/pop-rsi gadgets in the binary.
#undef _FORTIFY_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void vulnerable_function() {
    char buf[128];
    read(STDIN_FILENO, buf, 512);
}

int main(int argc, char** argv) {
    write(STDOUT_FILENO, "Hello, World\n", 13);
    vulnerable_function();
}
