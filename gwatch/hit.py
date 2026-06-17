# -*- coding: utf-8 -*-
"""
gwatch.hit
~~~~~~~~~~

单条命中的数据结构。独立成模块以避免 engine / notify 循环依赖。
"""
from dataclasses import dataclass, field
from typing import List


@dataclass
class Hit:
    sha: str
    url: str
    repository: str
    path: str
    rule_group: str
    rule_corp: str
    rule_keyword: str
    rule_mode: str
    matched_lines: List[str] = field(default_factory=list)
    full_code: str = ""
    affects: dict = field(default_factory=dict)
    maybe_mistake: bool = False  # 内容命中内置内容黑名单
