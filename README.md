# 实验2A 源码说明 (Experiment 2A — ROP Source)

本目录为实验 2A「基于栈溢出的 ROP 利用」的源码文件夹, 共 7 题:

| 目录 | 题目 | 类型 | 关键防护 | 漏洞 | 利用手法 |
|------|------|------|----------|------|----------|
| `01_ret2text`    | ret2text     | 基础 ROP | NX | gets 溢出 | 跳转代码段中已有的 `system("/bin/sh")` |
| `02_ret2shellcode` | ret2shellcode | 基础 ROP | 无(栈可执行) | gets 溢出 | shellcode 写入 RWX 段后跳转执行 |
| `03_ret2syscall` | ret2syscall  | 基础 ROP | NX(静态链接) | gets 溢出 | ROP 构造 `execve("/bin/sh")` 系统调用 |
| `04_ret2libc1`   | ret2libc1    | 基础 ROP | NX | gets 溢出 | ret2libc: `system("/bin/sh")` |
| `05_ret2libc2`   | ret2libc2    | 基础 ROP | NX | gets 溢出 | 先用 gets 写入 `/bin/sh`, 再调 system |
| `06_ret2libc3`   | ret2libc3    | 基础 ROP | NX | gets 溢出 | 泄露 libc 基址后 `system("/bin/sh")` |
| `07_ret2csu`     | ret2csu      | 中高级 ROP (选做) | NX(64位) | read 溢出 | `__libc_csu_init` gadget 泄露 libc 后 `execve` |

每个目录包含:

- `vuln.c` — 漏洞程序源码(与实验提供的一致);
- `exp.py` — pwntools 编写的 exploit 脚本。

## 复现方式

1. **直接使用实验提供的官方二进制**(推荐, exp.py 地址即按此标定):
   ```bash
   # 在每个题目目录下放入官方二进制, 然后:
   cd 01_ret2text && python3 exp.py
   ```

2. **从源码编译**(仅供理解, 地址会变化, 需重算地址):
   ```bash
   bash build.sh
   ```

> exp.py 支持两种运行方式:
> - `python3 exp.py`      交互式获得 shell;
> - `python3 exp.py "id"` 自动执行 `id` 并打印结果(用于验证/演示)。

## 关于地址

exp.py 中的关键地址(如 `0x804863a`、`0x804a080`、gadget 地址等)是依据
**实验提供的官方二进制**(含调试符号, gcc 5.x 编译, 32 位绝对寻址)反汇编/搜索
得到的。这些二进制在 checksec 下表现为: NX 开启、无 canary、无 PIE。若换用
其它版本 gcc 重新编译, 代码布局会变化, 需要重新定位地址(报告正文给出了
每一步的定位方法)。
