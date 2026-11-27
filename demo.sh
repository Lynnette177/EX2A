#!/bin/bash
# =============================================================================
# demo.sh — 实验2A 一键演示脚本
#
# 用法(在 ex2a_pwn 容器内, 已 cd 到本源码目录):
#   bash demo.sh            # 逐题交互式演示(每题拿到 shell 后需手动 exit)
#   bash demo.sh --auto     # 自动模式: 每题自动执行 `id` 并打印, 无需交互
#
# 依赖: pwntools(含 checksec/ROPgadget), gcc-multilib(仅编译时需要), python3
# =============================================================================
set -e
cd "$(dirname "$0")"
export TERM=xterm

AUTO=0
[ "${1:-}" = "--auto" ] && AUTO=1

declare -a DIRS=(01_ret2text 02_ret2shellcode 03_ret2syscall 04_ret2libc1 05_ret2libc2 06_ret2libc3 07_ret2csu)
declare -a BINS=(ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 level5)

echo "=============================================================="
echo " 实验2A 基于栈溢出的 ROP 利用 — 演示"
echo " 环境: $(uname -m) / $(python3 -c 'import pwnlib; print("pwntools", pwnlib.__version__)')"
echo "=============================================================="

for i in "${!DIRS[@]}"; do
  d="${DIRS[$i]}"
  b="${BINS[$i]}"
  echo
  echo "############ [$d] ############"
  echo "[*] checksec $d/$b"
  checksec --file "$d/$b" 2>/dev/null | sed -n '2,8p'

  if [ "$AUTO" = "1" ]; then
    echo "[*] 运行 exploit (自动执行 id 并打印输出) ..."
    ( cd "$d" && timeout 30 python3 exp.py id 2>&1 )
  else
    echo "[*] 运行 exploit (交互式, 拿到 shell 后输入命令, 输入 exit 退出) ..."
    ( cd "$d" && python3 exp.py )
  fi
done

echo
echo "=============================================================="
echo " 全部题目演示结束。"
echo "=============================================================="
