# -*- coding: utf-8 -*-
"""
gwatch.filter
~~~~~~~~~~~~~

内置的误报过滤规则，借鉴自 GSIL：

- exclude_repository_rules：仓库名 / 路径命中正则则跳过（如 github.io 博客）
- exclude_codes_rules：内容命中正则则标记为「疑似误报」放到独立桶里

同时支持用户自定义黑白名单（在配置文件中提供）。
"""
import re
from typing import List, Iterable, Optional

# 仓库 / 路径黑名单（命中即跳过）
DEFAULT_REPOSITORY_RULES: List[str] = [
    # 命中 `github.io` 用户页或 `github.com` 仓库路径中的任何位置即跳过
    r"(github\.io)|(github\.com)",
    r"(app/src/main)",
    r"(crawler)|(spider)|(scrapy)|(爬虫)",
    r"((开发文档)|(api))",
    r"(jquery)|(contact)|(readme)|(authors)",
    r"(surge)|(adblock)|(hosts)|(\.pac)|(ads)|(blacklist)|(package\.json)|(podspec\.json)|(tracking_servers)",
    r"(linux_command_set)|(domains)|(domain-list)|(easylist)|(urls)|(http_analytic)|(filtersregistry)|(sdk)|(\.html)|(\.apk)",
]

# 内容黑名单（命中则标为「疑似误报」，依然保留供人工核查）
DEFAULT_CODE_RULES: List[str] = [
    r"(href)",
    r"(iframe\ src)",
    r"(mailto:)",
    r"(\]\()",
    r"(npm\.taobao\.org)",
    r"(HOST-SUFFIX)|(DOMAIN-SUFFIX)",
]

# 公共邮箱后缀（mail 模式直接跳过）
DEFAULT_PUBLIC_MAIL_DOMAINS = {
    "gmail.com", "qq.com", "163.com", "126.com", "139.com",
    "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "sina.com", "sina.com.cn", "sohu.com", "yeah.net", "foxmail.com",
    "aliyun.com", "example.com", "example.org", "test.com",
}


def compile_patterns(patterns: Iterable[str]) -> List[re.Pattern]:
    return [re.compile(p) for p in patterns]


def is_excluded_repository(full_name: str, path: str, patterns: List[re.Pattern]) -> bool:
    """仓库路径命中黑名单则返回 True。"""
    if not patterns:
        return False
    fp = f"{full_name.lower()}/{path.lower()}"
    for p in patterns:
        if p.search(fp):
            return True
    return False


def is_excluded_code(matched_lines: List[str], patterns: List[re.Pattern]) -> bool:
    """命中内容黑名单则返回 True。"""
    if not patterns or not matched_lines:
        return False
    text = "\n".join(matched_lines)
    for p in patterns:
        if p.search(text):
            return True
    return False


def is_blacklisted(hit_url: str, blacklist: List[str]) -> bool:
    """URL 子串黑名单：黑名单字符串出现在 hit_url（不区分大小写）则跳过。

    主要用于 content-level 黑名单（仓库路径正则 + 用户名黑名单之外的任意
    字符串黑名单），目前 CLI 未直接暴露，留作扩展。
    """
    if not blacklist:
        return False
    url = hit_url.lower()
    for item in blacklist:
        if item.strip().lower() in url:
            return True
    return False


def is_blacklisted_user(owner_login: Optional[str], blacklist: List[str]) -> bool:
    """用户黑名单：owner.login 完全等于列表中任一项（不区分大小写）则跳过。"""
    if not blacklist or not owner_login:
        return False
    owner = owner_login.strip().lower()
    if not owner:
        return False
    for item in blacklist:
        if item.strip().lower() == owner:
            return True
    return False
