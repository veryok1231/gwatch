# -*- coding: utf-8 -*-
"""
gwatch.rule
~~~~~~~~~~~

规则定义与加载，沿用 GSIL 的 YAML 结构：

.. code-block:: yaml

    mycorp:                          # 规则分组（必填，对应 CLI 参数）
      公司A:                         # 公司 / 业务线名（必填，便于阅读）
        "internal-domain.com":       # 关键词（必填，可用空格分隔多个）
          mode: normal-match         # 匹配模式（可选，默认 normal-match）
          ext: java,php,go,yml       # 文件后缀（可选）
        "AKIDEXAMPLE":                # 多个关键词并列
          mode: only-match
          ext: py
      公司B:
        "secret-key": {}

匹配模式（与 GSIL 一致）：
  - normal-match：命中行 + 上下 3 行
  - only-match：只保留命中行
  - full-match：返回文件全部内容
  - mail：邮箱专用模式，提取邮箱 + 抓取标题
  - password：自动识别 password=xxx / pwd:xxx / secret:xxx / token=xxx 等行
             （关键词被忽略，全靠内置密码字段正则）
  - username：自动识别 username=xxx / login=xxx / account=xxx 等行
             （关键词被忽略，全靠内置账号字段正则）
"""
import logging
import os
import yaml
from dataclasses import dataclass, field
from typing import List, Optional

logger = logging.getLogger(__name__)

VALID_MODES = ("normal-match", "only-match", "full-match", "mail", "password", "username")


@dataclass
class Rule:
    types: str
    corp: str
    keyword: str
    mode: str = "normal-match"
    extension: Optional[str] = None

    def ext_query(self) -> str:
        """转成 GitHub 搜索语法中的 extension:xxx。"""
        if not self.extension:
            return ""
        parts = []
        for ext in self.extension.split(","):
            ext = ext.strip().lstrip(".")
            if ext:
                parts.append(f"extension:{ext.lower()}")
        return " ".join(parts)

    def github_query(self) -> str:
        """构造 GitHub Code Search 查询串。"""
        return f"{self.keyword} {self.ext_query()}".strip()


def _parse_rules_dict(rules_dict: dict) -> List[Rule]:
    """递归解析 YAML 字典为 Rule 列表。"""
    rules: List[Rule] = []
    for types, corp_dict in rules_dict.items():
        if not isinstance(corp_dict, dict):
            logger.warning(f"规则分组 {types!r} 不是字典，已跳过")
            continue
        for corp, kw_dict in corp_dict.items():
            if not isinstance(kw_dict, dict):
                logger.warning(f"公司 {corp!r} 规则格式错误，已跳过")
                continue
            for keyword, attr in kw_dict.items():
                attr = attr or {}
                mode = (attr.get("mode") or "normal-match").strip().lower()
                if mode not in VALID_MODES:
                    logger.warning(
                        f"[{corp}] {keyword!r} 的 mode={mode!r} 非法，"
                        f"应为 {VALID_MODES}，已回退为 normal-match"
                    )
                    mode = "normal-match"
                rules.append(
                    Rule(
                        types=types,
                        corp=corp,
                        keyword=keyword.strip(),
                        mode=mode,
                        extension=(attr.get("ext") or "").strip() or None,
                    )
                )
    return rules


def load_rules(path: str) -> dict:
    """读取 rules YAML，返回 {group_name: [Rule, ...]} 字典。"""
    if not os.path.isfile(path):
        raise FileNotFoundError(
            f"规则文件不存在: {path}\n"
            f"可参考 configs/rules.example.yaml 编写。"
        )
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    grouped: dict = {}
    for rules in _parse_rules_dict(raw):
        grouped.setdefault(rules.types, []).append(rules)
    return grouped


def list_rule_groups(path: str) -> List[str]:
    """返回规则文件里定义的所有分组名。"""
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return list((yaml.safe_load(f) or {}).keys())
