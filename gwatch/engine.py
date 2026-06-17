# -*- coding: utf-8 -*-
"""
gwatch.engine
~~~~~~~~~~~~~

GitHub Code Search 扫描引擎。融合 GSIL / GShark / Hawkeye 三者优点：

- 多 token 池（Hawkeye）：按 rate_remaining 排序，剩余 < max_per_token 时切换
- 分页 + hash 跳过（GSIL）：命中过的 sha 出现 3 次后整条规则跳过
- 速率限制检测（GShark）：遇 RateLimitError 自动 sleep 到 reset 时间
- 4 种匹配模式（GSIL）：normal-match / only-match / full-match / mail
- 影响资产提取（Hawkeye）：domain / ip / email
"""
import logging
import re
import socket
import time
from datetime import datetime, timezone
from typing import List, Optional, Tuple

import requests
from github import Github, GithubException, RateLimitExceededException

from .cache import HashCache
from .filter import (
    DEFAULT_REPOSITORY_RULES,
    DEFAULT_CODE_RULES,
    DEFAULT_PUBLIC_MAIL_DOMAINS,
    compile_patterns,
    is_excluded_repository,
    is_excluded_code,
    is_blacklisted_user,
)
from .hit import Hit
from .rule import Rule

logger = logging.getLogger(__name__)

REGEX_MAIL = r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)"
REGEX_HOST = r"@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)"
REGEX_IP = (r"^((([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}"
            r"([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]))$")
REGEX_DOMAIN = r"(?!\-)(?:[a-zA-Z\d\-]{0,62}[a-zA-Z\d]\.){1,126}(?!\d+)[a-zA-Z\d]{1,63}"
REGEX_EMAIL = (r"[\w!#$%&'*+/=?^_`{|}~-]+(?:\.[\w!#$%&'*+/=?^_`{|}~-]+)*"
               r"@(?:[\w](?:[\w-]*[\w])?\.)+[\w](?:[\w-]*[\w])?")
# 仅识别「字段名」
REGEX_PASSWORD = r"(?i)(pass(word)?|pwd|secret|token|api[_-]?key)"
REGEX_USERNAME = r"(?i)(user(name)?|login|account|uid)"

# 整行匹配：字段名 + = / : + 值（值长度 >= 4，过滤 placeholder / 空串 / 注释）
# - `(?<![a-zA-Z0-9])`：前面不能是字母/数字（避免 `xpassword` 这类假阳性）
# - `(?:[_\-][\w\-]+)?`：允许 `_id` / `-name` 等常见后缀
# - 值长度 >= 4：避免 `""` / `"x"` / 占位符
REGEX_PASSWORD_LINE = re.compile(
    r"(?i)(?<![a-zA-Z0-9])"
    r"(?:pass(?:word|wd)?|pwd|secret|token|api[_\-]?key|access[_\-]?key|"
    r"auth[_\-]?token|client[_\-]?secret|private[_\-]?key)"
    r"(?:[_\-][\w\-]+)?"
    r"\s*[=:]\s*"
    r"['\"]?([^\s'\"#,\)\]}{]{4,})['\"]?",
)
REGEX_USERNAME_LINE = re.compile(
    r"(?i)(?<![a-zA-Z0-9])"
    r"(?:user(?:name)?|login|account|uid|user[_\-]?id)"
    r"(?:[_\-][\w\-]+)?"
    r"\s*[=:]\s*"
    r"['\"]?([^\s'\"#,\)\]}{]{2,})['\"]?",
)


# ----------------------------------------------------------------------- #
#  Token pool
# ----------------------------------------------------------------------- #

class TokenPool:
    """管理多个 GitHub token，自动挑选剩余次数最多的。"""

    class AllTokensInvalid(Exception):
        """所有 token 都鉴权失败（401 / 403）时抛出，调用方应直接终止扫描。"""

    def __init__(self, tokens: List[str], proxy: str = "", max_per_token: int = 5,
                 sleep_between: float = 2.0):
        if not tokens:
            raise ValueError("至少需要 1 个 GitHub Token（在 config.yaml 的 github.tokens 中配置）")
        self.tokens = tokens
        self.proxy = proxy.strip() or None
        self.max_per_token = max_per_token
        self.sleep_between = sleep_between
        self._clients: dict = {}  # token -> Github
        self._bad_tokens: set = set()  # 401 / 403 的 token，避免重复探测

    def _build(self, token: str) -> Github:
        kwargs = {"login_or_token": token, "per_page": 30}
        if self.proxy:
            # PyGithub 不直接支持 proxy，借助 requests session
            session = requests.Session()
            session.proxies = {"http": self.proxy, "https": self.proxy}
            kwargs["requests_session"] = session
        return Github(**kwargs)

    def client(self, token: str) -> Github:
        if token not in self._clients:
            self._clients[token] = self._build(token)
        return self._clients[token]

    def rate_info(self, g: Github) -> Tuple[int, int, int]:
        """返回 (remaining, limit, reset_unix_ts)。探测失败返回 (-1, -1, -1)。

        兼容 PyGithub 1.x（``get_rate_limit().core``）和 2.x
        （``get_rate_limit().rate`` / ``get_rate_limit().resources['core']``）。
        """
        try:
            rl = g.get_rate_limit()
            # PyGithub 2.x：顶层 .rate 字段直接对应 core
            rate = getattr(rl, "rate", None)
            if rate is None:
                # PyGithub 2.x 备选：resources['core']
                resources = getattr(rl, "resources", None) or {}
                rate = resources.get("core") if isinstance(resources, dict) else None
            if rate is None:
                # PyGithub 1.x：.core
                rate = getattr(rl, "core", None)
            if rate is None:
                return -1, -1, -1
            return int(rate.remaining), int(rate.limit), int(rate.reset.timestamp())
        except GithubException:
            return -1, -1, -1
        except Exception:
            return -1, -1, -1

    def _is_bad_creds(self, g: Github) -> bool:
        try:
            g.get_rate_limit()  # 一次只读，不消耗搜索配额
            return False
        except GithubException as e:
            return e.status in (401, 403)

    def pick(self) -> Tuple[Github, str]:
        """挑选剩余次数最多的有效 token；全部失效时抛 ``AllTokensInvalid``。"""
        best, best_token, best_rem = None, None, -1
        for t in list(self.tokens):
            if t in self._bad_tokens:
                continue
            g = self.client(t)
            if self._is_bad_creds(g):
                logger.error(f"token ...{t[-4:]} 鉴权失败，已加入黑名单跳过")
                self._bad_tokens.add(t)
                continue
            rem, _, _ = self.rate_info(g)
            logger.debug(f"token ...{t[-4:]} 剩余 {rem}")
            if rem > best_rem:
                best, best_token, best_rem = g, t, rem

        if best is None:
            raise self.AllTokensInvalid(
                "所有 GitHub Token 都无法鉴权（401/403），请检查 config.yaml 的 tokens 配置"
            )

        if best_rem <= self.max_per_token:
            # 全部有效 token 都不够用：等最快的那个 reset
            valid = [t for t in self.tokens if t not in self._bad_tokens]
            # 兼容 PyGithub 1.x (.core) / 2.x (.rate) — 用 helper 拿 reset 时间
            resets = []
            for t in valid:
                g = self.client(t)
                _, _, reset_ts = self.rate_info(g)
                if reset_ts > 0:
                    resets.append(reset_ts)
            if not resets:
                # 都探测不到，5 秒后退出等待循环（避免死等）
                time.sleep(5)
                return best, best_token
            reset_ts = max(resets)
            wait = max(reset_ts - int(time.time()), 5)
            logger.warning(f"所有 token 剩余次数 ≤ {self.max_per_token}，等待 {wait}s 直到 reset")
            time.sleep(wait + 2)
        return best, best_token


# ----------------------------------------------------------------------- #
#  Scanner
# ----------------------------------------------------------------------- #

class GitHubScanner:
    # 单条规则连续被速率限制时，最多重试次数（不递归）
    _RATE_LIMIT_RETRIES = 2

    def __init__(self, pool: TokenPool, pages: int = 3, per_page: int = 30,
                 cache: Optional[HashCache] = None,
                 repo_blacklist: Optional[List[str]] = None,
                 repo_user_blacklist: Optional[List[str]] = None,
                 code_blacklist: Optional[List[str]] = None):
        self.pool = pool
        self.pages = pages
        self.per_page = per_page
        self.cache = cache
        self.repo_pats = compile_patterns(DEFAULT_REPOSITORY_RULES + (repo_blacklist or []))
        self.code_pats = compile_patterns(DEFAULT_CODE_RULES + (code_blacklist or []))
        self.user_blacklist = [s.strip() for s in (repo_user_blacklist or []) if s.strip()]

    # ---------- 匹配模式 ---------- #

    def _keywords(self, rule: Rule) -> List[str]:
        if '"' in rule.keyword:
            return [rule.keyword.replace('"', "")]
        if " " in rule.keyword:
            return rule.keyword.split()
        return [rule.keyword]

    def _match_lines(self, code: str, rule: Rule) -> List[str]:
        """根据 mode 截取匹配行。"""
        if not code:
            return []
        if rule.mode == "full-match":
            return code.splitlines()[:200]  # 防止单文件爆内存
        if rule.mode == "mail":
            return self._extract_mails(code)

        # 替换 <img> 防止把 base64 拉进来
        code = code.replace("<img", "")
        lines = code.splitlines()
        kws = self._keywords(rule)

        if rule.mode == "only-match":
            return [l for l in lines if any(k in l for k in kws)]

        # password 模式：用 REGEX_PASSWORD_LINE 自动识别 password=xxx / pwd:xxx 等行
        if rule.mode == "password":
            return [l for l in lines if REGEX_PASSWORD_LINE.search(l)]

        # username 模式：用 REGEX_USERNAME_LINE 自动识别 username=xxx / user:xxx 等行
        if rule.mode == "username":
            return [l for l in lines if REGEX_USERNAME_LINE.search(l)]

        # normal-match: 命中行 + 上下 3 行
        matched = []
        for idx, line in enumerate(lines):
            if any(k in line for k in kws):
                for off in range(-3, 4):
                    j = idx + off
                    if 0 <= j < len(lines) and lines[j].strip():
                        matched.append(lines[j])
        # 去重保序
        seen = set()
        return [x for x in matched if not (x in seen or seen.add(x))]

    def _extract_mails(self, code: str) -> List[str]:
        mails = re.findall(REGEX_MAIL, code)
        results, seen = [], set()
        for m in mails:
            m = m.strip().lower()
            if m in seen:
                continue
            host = re.findall(REGEX_HOST, m)
            host = host[0] if host else ""
            if host in DEFAULT_PUBLIC_MAIL_DOMAINS:
                continue
            seen.add(m)
            results.append(f"{m}  (host={host})")
        return results

    # ---------- 影响资产提取 ---------- #

    def _extract_affects(self, code: str) -> dict:
        if not code:
            return {"domains": [], "ips": [], "emails": []}
        try:
            text = code.decode("utf-8", errors="ignore") if isinstance(code, bytes) else str(code)
        except Exception:
            text = ""
        domains = list({d.lower() for d in re.findall(REGEX_DOMAIN, text) if "." in d})
        ips = list({ip for ip in re.findall(REGEX_IP, text)})
        emails = list({e.lower() for e in re.findall(REGEX_EMAIL, text)})

        # 过滤垃圾
        domains = [d for d in domains if not d.endswith(("github.io", "github.com"))]
        return {"domains": domains[:50], "ips": ips[:50], "emails": emails[:50]}

    # ---------- 主入口 ---------- #

    def scan(self, rule: Rule) -> List[Hit]:
        """执行一条规则，返回命中列表。

        速率限制：最多重试 ``_RATE_LIMIT_RETRIES`` 次（不再递归，避免爆栈）。
        """
        query = rule.github_query()
        logger.info(f"[{rule.corp}] 搜索: {query!r}")

        for attempt in range(self._RATE_LIMIT_RETRIES + 1):
            g, tok = self.pool.pick()  # AllTokensInvalid 让 runner 捕获并短路
            try:
                results = g.search_code(query, sort="indexed", order="desc")
                break  # 成功
            except RateLimitExceededException as e:
                wait = max(int((e.reset_at - datetime.now(timezone.utc)).total_seconds()), 5)
                logger.warning(
                    f"触发速率限制，{wait}s 后重试 (第 {attempt+1}/"
                    f"{self._RATE_LIMIT_RETRIES + 1} 次)"
                )
                time.sleep(wait + 2)
            except GithubException as e:
                logger.error(f"[{rule.corp}] GitHub API 异常: {e.status} {e.data}")
                return []
        else:
            logger.error(f"[{rule.corp}] 连续 {self._RATE_LIMIT_RETRIES + 1} 次速率限制，放弃")
            return []

        try:
            total = results.totalCount
        except Exception as e:
            logger.warning(f"[{rule.corp}] 获取 totalCount 失败 ({e!r})，按配置页数扫描")
            total = self.pages * self.per_page

        if total == 0:
            logger.info(f"[{rule.corp}] total=0，无命中")
            return []

        pages = min(self.pages, max(1, (total + self.per_page - 1) // self.per_page))
        logger.info(f"[{rule.corp}] total={total}  pages={pages}  per_page={self.per_page}")

        hits: List[Hit] = []
        for page in range(pages):
            try:
                page_items = results.get_page(page)
            except (GithubException, socket.timeout) as e:
                logger.warning(f"[{rule.corp}] 第 {page+1} 页失败: {e}")
                time.sleep(self.pool.sleep_between)
                continue

            for content in page_items:
                hit = self._process_item(content, rule, g, tok)
                if hit:
                    hits.append(hit)

            time.sleep(self.pool.sleep_between)

        return hits

    def _process_item(self, content, rule: Rule, g: Github, tok: str) -> Optional[Hit]:
        url = content.html_url
        repo = content.repository.full_name
        path = content.path
        try:
            sha = content.sha
        except Exception:
            return None
        if not sha:
            return None

        # 1) 缓存 / 用户黑名单（owner.login 匹配）/ 仓库路径黑名单
        if self.cache and self.cache.known([sha]):
            return None
        owner_login = None
        try:
            owner_login = content.repository.owner.login
        except Exception:
            pass
        if is_blacklisted_user(owner_login, self.user_blacklist):
            return None
        if is_excluded_repository(repo, path, self.repo_pats):
            return None

        # 2) 取代码
        try:
            code_bytes = content.decoded_content
            code = code_bytes.decode("utf-8", errors="replace")
        except Exception as e:
            logger.warning(f"读取文件失败 {url}: {e}")
            return None

        # 3) 匹配
        matched = self._match_lines(code, rule)
        if not matched:
            return None

        # 4) 内容黑名单 → 标记疑似误报
        maybe = is_excluded_code(matched, self.code_pats)
        # 5) 影响资产
        affects = self._extract_affects(code_bytes)

        # 6) 速率检查：低于阈值时本轮不再发请求
        try:
            rem, _, _ = self.pool.rate_info(g)
            if 0 <= rem <= self.pool.max_per_token:
                logger.warning(f"token ...{tok[-4:]} 即将耗尽，本轮结束")
        except Exception:
            pass

        return Hit(
            sha=sha,
            url=url,
            repository=repo,
            path=path,
            rule_group=rule.types,
            rule_corp=rule.corp,
            rule_keyword=rule.keyword,
            rule_mode=rule.mode,
            matched_lines=matched,
            full_code=code if len(code) < 200_000 else code[:200_000],
            affects=affects,
            maybe_mistake=maybe,
        )

    def verify_tokens(self) -> List[Tuple[str, bool, str]]:
        """验证所有 token，返回 [(token_suffix, ok, msg), ...]。"""
        out = []
        for t in self.pool.tokens:
            g = self.pool.client(t)
            rem, lim, reset = self.pool.rate_info(g)
            if rem >= 0:
                out.append((t[-4:], rem > 0, f"remaining={rem}/{lim} reset={reset}"))
                continue
            # rate_info 已吞掉异常；这里直接探测原始异常
            try:
                g.get_rate_limit()
                out.append((t[-4:], False, "rate_info 返回 -1 但 get_rate_limit 成功（未知原因）"))
            except GithubException as e:
                out.append((t[-4:], False, f"{e.status} {e.data}"))
            except Exception as e:
                out.append((t[-4:], False, f"{type(e).__name__}: {e}"))
        return out
