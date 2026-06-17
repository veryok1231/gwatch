#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gwatch — GitHub 敏感信息泄露监控（命令行版）

子命令：
  scan    扫描指定规则分组（多个用逗号分隔，留空扫描全部）
  verify  校验 GitHub Token 是否可用
  report  打印本地缓存统计
  groups  列出规则文件中定义的所有分组
"""
import argparse
import os
import sys

# 允许直接以 `python gwatch.py` 形式运行
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gwatch import __version__
from gwatch.runner import run_scan, run_verify, run_report
from gwatch.rule import list_rule_groups


DEFAULT_CONFIG = "./configs/config.yaml"
DEFAULT_RULES = "./configs/rules.yaml"


def cmd_scan(args):
    groups = [g.strip() for g in (args.groups or "").split(",") if g.strip()]
    feishu_override = None
    if args.lt or args.ls:
        feishu_override = {
            "enabled": True,
            "webhook": args.lt or "",
            "secret": args.ls or "",
        }
    return run_scan(
        args.config, args.rules, groups,
        dry_run=args.dry_run,
        feishu_override=feishu_override,
    )


def cmd_verify(args):
    return run_verify(args.config)


def cmd_report(args):
    return run_report(args.config)


def cmd_groups(args):
    groups = list_rule_groups(args.rules)
    if not groups:
        print("（无规则或规则文件不存在）")
    else:
        print("规则分组：")
        for g in groups:
            print(f"  - {g}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    # 子命令共享 -c / -r / --lt / --ls：用一个隐藏的 parent parser，避免「-c 在子命令后」识别不到
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", default=DEFAULT_CONFIG, help="配置文件路径 (YAML)")
    common.add_argument("-r", "--rules", default=DEFAULT_RULES, help="规则文件路径 (YAML)")
    common.add_argument(
        "--lt", "--feishu-token", default=None,
        help="飞书机器人 webhook token（拼成 https://open.feishu.cn/open-apis/bot/v2/hook/<lt>，"
             "或传完整 URL）。覆盖配置文件中的 notify.feishu.webhook。",
    )
    common.add_argument(
        "--ls", "--feishu-secret", default=None,
        help="飞书机器人加签校验密钥。覆盖配置文件中的 notify.feishu.secret。",
    )

    parser = argparse.ArgumentParser(
        prog="gwatch",
        description="GitHub 敏感信息泄露监控（CLI 工具，支持飞书 / 本地落盘）",
        parents=[common],
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="执行扫描", parents=[common])
    p_scan.add_argument("groups", nargs="?", default="", help="规则分组（逗号分隔，留空扫全部）")
    p_scan.add_argument(
        "--dry-run", action="store_true",
        help="只扫描 + 落盘，不发送飞书 / webhook 通知",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_verify = sub.add_parser("verify", help="校验 GitHub Token", parents=[common])
    p_verify.set_defaults(func=cmd_verify)

    p_report = sub.add_parser("report", help="查看本地缓存统计", parents=[common])
    p_report.set_defaults(func=cmd_report)

    p_groups = sub.add_parser("groups", help="列出规则分组", parents=[common])
    p_groups.set_defaults(func=cmd_groups)

    return parser


def main():
    parser = _build_parser()
    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except FileNotFoundError as e:
        print(f"\n❌ {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n⚠️  用户中断", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
