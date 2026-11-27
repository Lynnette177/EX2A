#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_rwx.py — 复现 ret2shellcode 所需的 ELF 段权限修补

背景: 经典的 ret2shellcode 题目要求 shellcode 落在一个可读可写可执行(RWX)
      的内存区域。实验提供的官方二进制中, 全局数组 buf2 所在的 LOAD 段
      被标记为 RWE(可读可写可执行)。但用较新的 gcc 编译时, 数据段默认
      只是 RW(不可执行), 即使加了 -z execstack 也只会让"栈"可执行,
      数据段仍是 RW。为了让 buf2 所在的段可执行, 需要把该可写 LOAD 段
      的 p_flags 加上 PF_X。

用法:
    python3 patch_rwx.py <elf路径>

说明: 本脚本只修改"可写(PT_W)但不可执行"的 LOAD 段的 p_flags, 使其变为
      可执行(RWE), 与官方二进制行为一致。仅用于本实验的教学复现。
"""
import struct
import sys


def patch(path: str) -> int:
    data = bytearray(open(path, 'rb').read())
    if data[:4] != b'\x7fELF':
        raise SystemExit('not an ELF file')

    if data[4] == 1:            # ELFCLASS32
        e_phoff = struct.unpack_from('<I', data, 0x1c)[0]
        e_phentsize = struct.unpack_from('<H', data, 0x2a)[0]
        e_phnum = struct.unpack_from('<H', data, 0x2c)[0]
        p_flags_off = 24
    elif data[4] == 2:          # ELFCLASS64
        e_phoff = struct.unpack_from('<Q', data, 0x20)[0]
        e_phentsize = struct.unpack_from('<H', data, 0x36)[0]
        e_phnum = struct.unpack_from('<H', data, 0x38)[0]
        p_flags_off = 4
    else:
        raise SystemExit('not ELF32/ELF64')

    changed = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from('<I', data, off)[0]
        if p_type == 1:                 # PT_LOAD
            p_flags = struct.unpack_from('<I', data, off + p_flags_off)[0]
            if (p_flags & 0x2) and not (p_flags & 0x1):   # 可写但不可执行
                p_flags |= 0x1
                struct.pack_into('<I', data, off + p_flags_off, p_flags)
                changed += 1

    open(path, 'wb').write(data)
    return changed


if __name__ == '__main__':
    if len(sys.argv) != 2:
        print(__doc__)
        raise SystemExit(1)
    n = patch(sys.argv[1])
    print(f'patched {sys.argv[1]}: {n} writable LOAD segment(s) made executable')
