#!/bin/bash
# =============================================================================
# build.sh — 实验2A 全部题目的编译脚本
#
# 说明:
#   * 本脚本从 vuln.c 编译出与官方二进制"同构"的目标程序(绝对寻址、关 PIE)。
#   * 但 exploit(exp.py) 中的地址是依据"实验提供的官方二进制"标定的,
#     因此建议直接使用官方二进制运行 exp.py(见 README.md)。
#   * 02_ret2shellcode 需要让 shellcode 落在可执行段, 因此编译后用
#     patch_rwx.py 把可写数据段改为可执行(RWE)。
#
# 环境: 32 位需要 gcc-multilib (Debian/Ubuntu 下 `apt install gcc-multilib`),
#       以及 pwntools(用于 exp.py)。
# =============================================================================
set -e
cd "$(dirname "$0")"

echo "[*] 编译 01_ret2text"
gcc -m32 -fno-stack-protector -no-pie -z noexecstack -o 01_ret2text/ret2text 01_ret2text/vuln.c

echo "[*] 编译 02_ret2shellcode (并修补数据段为 RWX)"
gcc -m32 -fno-stack-protector -no-pie -z execstack -o 02_ret2shellcode/ret2shellcode 02_ret2shellcode/vuln.c
python3 patch_rwx.py 02_ret2shellcode/ret2shellcode

echo "[*] 编译 03_ret2syscall (静态链接)"
gcc -m32 -static -fno-stack-protector -no-pie -o 03_ret2syscall/ret2syscall 03_ret2syscall/vuln.c

echo "[*] 编译 04_ret2libc1"
gcc -m32 -fno-stack-protector -no-pie -z noexecstack -o 04_ret2libc1/ret2libc1 04_ret2libc1/vuln.c

echo "[*] 编译 05_ret2libc2"
gcc -m32 -fno-stack-protector -no-pie -z noexecstack -o 05_ret2libc2/ret2libc2 05_ret2libc2/vuln.c

echo "[*] 编译 06_ret2libc3"
gcc -m32 -fno-stack-protector -no-pie -z noexecstack -o 06_ret2libc3/ret2libc3 06_ret2libc3/vuln.c

echo "[*] 编译 07_ret2csu (64 位)"
gcc -fno-stack-protector -no-pie -o 07_ret2csu/level5 07_ret2csu/vuln.c

echo "[+] 编译完成。"
echo "    注意: exp.py 针对官方二进制标定地址, 若用本脚本重新编译的二进制,"
echo "          地址会变化, 需重新计算后再修改 exp.py。"
