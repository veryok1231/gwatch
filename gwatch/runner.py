# -*- coding: utf-8 -*-
"""
gwatch.runner
~~~~~~~~~~~~~

串联 config / rule / engine / cache / notify 五大组件的统一执行入口。
"""
import logging
import os
import sys
from datetime import datetime
from typing import List, Optional

from .config import load_config, get_storage_paths
from .rule import load_rules, Rule
from .engine import TokenPool, GitHubScanner
from .hit import Hit
from .cache import HashCache
from .notify import send_feishu, send_webhook, save_local
from .logger import configure_root

logger = logging.getLogger(__name__)


def _build_feishu_webhook(lt: str) -> str:
    """``--lt`` 既可以是裸 UUID，也可以是完整 URL；统一处理。"""
    if not lt:
        return ""
    if lt.startswith("http://") or lt.startswith("https://"):
        return lt
    return f"https://open.feishu.cn/open-apis/bot/v2/hook/{lt}"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _init_logging(cfg: dict, with_file: bool = True) -> None:
    """在每个子命令入口处调用一次，配置 ``gwatch`` 根 logger。"""
    configure_root(
        log_dir=cfg["log"].get("dir") if with_file else None,
        level=cfg["log"].get("level", "INFO"),
    )


def run_verify(config_path: str) -> int:
    """验证所有 token 是否可用。"""
    cfg = load_config(config_path, create_storage=False)
    _init_logging(cfg, with_file=False)

    if not cfg["github"].get("tokens"):
        print("\n❌ 配置文件中 github.tokens 为空，请先填入 GitHub Token")
        return 2

    pool = TokenPool(
        tokens=cfg["github"]["tokens"],
        proxy=cfg["github"].get("proxy", ""),
        max_per_token=cfg["github"].get("max_per_token", 5),
    )
    scanner = GitHubScanner(pool, pages=1, per_page=1, cache=None)
    rows = scanner.verify_tokens()

    print(f"\n{'Token 后缀':<10} {'状态':<6} 详情")
    print("-" * 60)
    ok = 0
    for suffix, status, msg in rows:
        flag = "✅ OK" if status else "❌ FAIL"
        print(f"...{suffix:<7} {flag}  {msg}")
        if status:
            ok += 1
    print(f"\n通过 {ok}/{len(rows)}")
    return 0 if ok == len(rows) else 1


def run_scan(config_path: str, rules_path: str, rule_groups: List[str],
             dry_run: bool = False,
             feishu_override: Optional[dict] = None) -> int:
    """扫描入口。rule_groups 为空时扫描所有分组。

    :param dry_run: 只扫描 + 落盘，不发飞书 / webhook（默认 False）。
    :param feishu_override: 由 ``--lt`` / ``--ls`` CLI 覆盖的飞书配置，格式
        ``{"enabled": bool, "webhook": str, "secret": str}``；为 None 时用 YAML。
    """
    cfg = load_config(config_path)  # 默认创建 storage
    _init_logging(cfg)
    paths = get_storage_paths(cfg)

    if not cfg["github"].get("tokens"):
        logger.error("配置文件中 github.tokens 为空，无法扫描")
        return 2

    grouped_rules = load_rules(rules_path)
    if rule_groups:
        unknown = [g for g in rule_groups if g not in grouped_rules]
        if unknown:
            logger.error(f"未定义的规则分组: {unknown}\n已有分组: {list(grouped_rules.keys())}")
            return 2
        rules: List[Rule] = []
        for g in rule_groups:
            rules.extend(grouped_rules[g])
    else:
        rules = [r for rs in grouped_rules.values() for r in rs]

    if not rules:
        logger.error("规则列表为空，请检查 rules 文件")
        return 2

    logger.info(f"加载规则 {len(rules)} 条，分组: {rule_groups or list(grouped_rules.keys())}")

    # 组件初始化
    try:
        pool = TokenPool(
            tokens=cfg["github"]["tokens"],
            proxy=cfg["github"].get("proxy", ""),
            max_per_token=cfg["github"].get("max_per_token", 5),
            sleep_between=cfg["github"].get("sleep_between", 2.0),
        )
    except ValueError as e:
        logger.error(str(e))
        return 2
    cache = HashCache(paths["hash_db"])

    blacklist_cfg = cfg.get("blacklist", {}) or {}
    scanner = GitHubScanner(
        pool=pool,
        pages=cfg["github"].get("pages", 3),
        per_page=cfg["github"].get("per_page", 30),
        cache=cache,
        repo_blacklist=blacklist_cfg.get("repositories", []),
        repo_user_blacklist=blacklist_cfg.get("users", []),
        code_blacklist=blacklist_cfg.get("codes", []),
    )

    stime = _now()
    all_hits: List[Hit] = []
    failed = 0
    auth_failed = False
    for rule in rules:
        try:
            hits = scanner.scan(rule)
        except TokenPool.AllTokensInvalid as e:
            logger.error(str(e))
            auth_failed = True
            break  # 所有 token 都失效，继续跑其他规则也是同样的错
        except Exception as e:
            logger.error(f"[{rule.corp}] {rule.keyword} 扫描异常: {e!r}")
            failed += 1
            continue

        if not hits:
            logger.info(f"[{rule.corp}] {rule.keyword} 无新命中")
            continue

        # 写缓存
        cache.add([(h.sha, h.rule_group, h.rule_keyword, h.url) for h in hits])
        all_hits.extend(hits)
        logger.info(f"[{rule.corp}] {rule.keyword} 命中 {len(hits)} 条")

    etime = _now()
    logger.info(
        f"扫描完成，共 {len(all_hits)} 条新命中 / {failed} 条规则失败 ({stime} ~ {etime})"
    )

    if auth_failed:
        print(f"\n❌ 所有 Token 鉴权失败，已终止扫描 ({stime} ~ {etime})")
        return 2

    if not all_hits:
        msg = f"\n✅ 扫描完成，无新命中 ({stime} ~ {etime})"
        if failed:
            msg += f"（{failed} 条规则失败）"
        print(msg)
        return 1 if failed == len(rules) else 0

    # 按 rule_group 拆分后分别推送（避免一次推送过多）
    by_group: dict = {}
    for h in all_hits:
        by_group.setdefault(h.rule_group, []).append(h)

    feishu_cfg = cfg["notify"].get("feishu", {})
    if feishu_override:
        feishu_cfg = {**feishu_cfg, **feishu_override}
        if feishu_cfg.get("webhook") and not str(feishu_cfg["webhook"]).startswith("http"):
            feishu_cfg["webhook"] = _build_feishu_webhook(feishu_cfg["webhook"])
        logger.info("飞书配置来自 CLI (--lt/--ls)，覆盖 YAML")
    webhook_cfg = cfg["notify"].get("webhook", {})

    for group, hits in by_group.items():
        # 本地
        if cfg["notify"].get("local", {}).get("enabled", True):
            save_local(paths["results"], group, hits, stime, etime)
        if dry_run:
            continue
        # 飞书
        if feishu_cfg.get("enabled"):
            send_feishu(
                webhook=feishu_cfg["webhook"],
                hits=hits,
                stime=stime,
                etime=etime,
                secret=feishu_cfg.get("secret", ""),
            )
        # 通用 webhook
        if webhook_cfg.get("enabled"):
            send_webhook(
                url=webhook_cfg["url"],
                hits=hits,
                stime=stime,
                etime=etime,
                template=webhook_cfg.get("template", "text"),
            )

    print(f"\n🚨 发现 {len(all_hits)} 条新命中，已通知 / 落盘 ({stime} ~ {etime})")
    return 1 if failed == len(rules) else 0


def run_report(config_path: str) -> int:
    """查看当前缓存统计。"""
    cfg = load_config(config_path, create_storage=False)
    _init_logging(cfg, with_file=False)
    paths = get_storage_paths(cfg)
    cache = HashCache(paths["hash_db"])
    stats = cache.stats()
    print("\n📊 缓存统计:")
    print(f"   总记录: {stats['total']}")
    if stats["by_group"]:
        print("   分组分布:")
        for g, n in sorted(stats["by_group"].items(), key=lambda x: -x[1]):
            print(f"     - {g}: {n}")
    return 0
