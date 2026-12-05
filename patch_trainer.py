"""Generate a separate compatibility executable from a user-supplied original."""
import argparse
from pathlib import Path
import struct
import sys


def main():
    parser=argparse.ArgumentParser(description='PBZTrainer v1.11.16 UE4SS compatibility patch generator')
    parser.add_argument('--input',type=Path,help='Original upstream PBZTrainer EXE')
    parser.add_argument('--output',type=Path,help='New EXE path; existing files are never overwritten')
    args=parser.parse_args()
    if struct.calcsize('P')!=8:
        parser.exit(1,'Please use 64-bit Python.\n')
    if not __debug__:
        parser.exit(1,'Do not run Python with -O; patch validation must remain enabled.\n')
    try:
        from compat_core import ROOT,build
        from compat_v2 import patch_bridge_v2
    except ModuleNotFoundError:
        parser.exit(1,'Dependencies are missing. Run install_dependencies.cmd or pip install -r requirements.txt.\n')
    if args.input is None:
        print('请将原作者的 PBZTrainer v1.11.16 EXE 拖入此窗口，然后按 Enter。')
        value=input('原文件路径：').strip().strip('"').strip("'")
        if not value:
            parser.exit(1,'没有选择原文件。\n')
        args.input=Path(value)
    output=args.output or ROOT/'output'/'PBZTrainer-v1.11.16-UE4SS-compat-v2-test.exe'
    try:
        report=build(args.input,output,patch_bridge_v2)
    except (OSError,ValueError,AssertionError,StopIteration) as exc:
        parser.exit(1,f'生成失败：{str(exc) or "输入结构或补丁校验失败"}\n原文件未被覆盖。\n')
    print('生成完成：'+str(output.resolve()))
    print('输出 SHA256：'+report['output_exe_sha256'])
    print('模块缓存标识：'+report['patched_bridge_sha256'][:16])
    print('使用前请完全退出游戏和旧修改器，再重开游戏并使用新文件。')
    print('工具版本 0.1.0；基础修改器版本仍为原作者的 1.11.16。')


if __name__=='__main__':
    main()
