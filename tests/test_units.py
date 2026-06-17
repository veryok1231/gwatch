# -*- coding: utf-8 -*-
"""
gwatch 单元测试：不依赖 GitHub / 网络，验证 rule / filter / cache / config / logger
的本地行为。

运行：
    python3 -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gwatch.filter import (
    DEFAULT_REPOSITORY_RULES,
    compile_patterns,
    is_excluded_repository,
    is_excluded_code,
    is_blacklisted,
    is_blacklisted_user,
)
from gwatch.rule import Rule, _parse_rules_dict
from gwatch.cache import HashCache
from gwatch.config import _deep_merge, DEFAULT_CONFIG
from gwatch.logger import get_logger, configure_root


class TestDeepMerge(unittest.TestCase):
    def test_override_primitive(self):
        merged = _deep_merge({"a": 1, "b": 2}, {"a": 10})
        self.assertEqual(merged, {"a": 10, "b": 2})

    def test_nested_override(self):
        merged = _deep_merge({"a": {"x": 1, "y": 2}}, {"a": {"x": 99}})
        self.assertEqual(merged, {"a": {"x": 99, "y": 2}})

    def test_override_none(self):
        merged = _deep_merge({"a": 1}, None)
        self.assertEqual(merged, {"a": 1})


class TestRuleParse(unittest.TestCase):
    def test_normalize_mode(self):
        rules = _parse_rules_dict({
            "g1": {
                "公司A": {
                    "AKIA": {"mode": "ONLY-MATCH", "ext": "env, yml"},
                    "hello": {},  # 默认 mode
                    "bad": {"mode": "weird-mode"},  # 非法 mode 应回退
                }
            }
        })
        self.assertEqual(len(rules), 3)
        by_kw = {r.keyword: r for r in rules}
        self.assertEqual(by_kw["AKIA"].mode, "only-match")
        self.assertEqual(by_kw["AKIA"].extension, "env, yml")
        self.assertEqual(by_kw["hello"].mode, "normal-match")
        self.assertEqual(by_kw["bad"].mode, "normal-match")  # 非法回退

    def test_github_query(self):
        r = Rule(types="g", corp="c", keyword='"AKIA"', mode="only-match",
                 extension="env,yml")
        self.assertIn('"AKIA"', r.github_query())  # 双引号在 keyword 内被剥掉
        self.assertIn("extension:env", r.github_query())
        self.assertIn("extension:yml", r.github_query())

    def test_github_query_multi_keyword(self):
        r = Rule(types="g", corp="c", keyword="foo bar baz", mode="normal-match")
        self.assertEqual(r.github_query(), "foo bar baz")


class TestFilter(unittest.TestCase):
    def setUp(self):
        self.pats = compile_patterns(DEFAULT_REPOSITORY_RULES)

    def test_github_io_excluded(self):
        # github.io 站点 → 排除
        self.assertTrue(is_excluded_repository("me/site", "index.html", self.pats))
        # 路径里出现 github.com 子串 → 排除
        self.assertTrue(is_excluded_repository("me/repo", "github.com/secret.js", self.pats))

    def test_normal_repo_not_excluded(self):
        self.assertFalse(is_excluded_repository("torvalds/linux", "kernel/sched.c", self.pats))

    def test_crawler_excluded(self):
        self.assertTrue(is_excluded_repository("me/spider-project", "main.py", self.pats))

    def test_code_blacklist(self):
        pats = compile_patterns([r"href"])
        self.assertTrue(is_excluded_code(['<a href="x">'], pats))
        self.assertFalse(is_excluded_code(['foo = 1'], pats))

    def test_url_blacklist_substring(self):
        self.assertTrue(is_blacklisted("https://github.com/x/y/blob/main/z", ["x/y"]))
        self.assertFalse(is_blacklisted("https://github.com/a/b", ["nope"]))

    def test_user_blacklist_exact_match(self):
        # 用户黑名单：精确匹配 owner.login（之前的 is_blacklisted 把 myorg 当 URL 子串
        # 误命中，这里只匹配 owner 完全等于）
        self.assertTrue(is_blacklisted_user("myorg", ["myorg"]))
        self.assertTrue(is_blacklisted_user("MyOrg", ["myorg"]))  # 大小写不敏感
        self.assertFalse(is_blacklisted_user("myorg-extra", ["myorg"]))
        self.assertFalse(is_blacklisted_user(None, ["myorg"]))
        self.assertFalse(is_blacklisted_user("myorg", []))


class TestHashCache(unittest.TestCase):
    def test_add_and_known(self):
        with tempfile.TemporaryDirectory() as d:
            cache = HashCache(os.path.join(d, "h.db"))
            self.assertEqual(cache.known(["a", "b"]), set())
            cache.add([("a", "g1", "k1", "u1"), ("b", "g1", "k1", "u2")])
            self.assertEqual(cache.known(["a", "b", "c"]), {"a", "b"})
            # 重复添加应被 IGNORE 忽略
            cache.add([("a", "g1", "k1", "u1")])
            self.assertEqual(cache.known(["a"]), {"a"})

    def test_stats(self):
        with tempfile.TemporaryDirectory() as d:
            cache = HashCache(os.path.join(d, "h.db"))
            cache.add([("a", "g1", "k1", "u1"), ("b", "g2", "k1", "u2"), ("c", "1", "k1", "u3")])
            s = cache.stats()
            self.assertEqual(s["total"], 3)
            self.assertEqual(s["by_group"]["1"], 1)  # 字符串 key 累加
            self.assertEqual(s["by_group"]["g1"], 1)
            self.assertEqual(s["by_group"]["g2"], 1)


class TestConfigDefaults(unittest.TestCase):
    def test_default_has_all_sections(self):
        for key in ("github", "storage", "notify", "log"):
            self.assertIn(key, DEFAULT_CONFIG)
        self.assertIn("tokens", DEFAULT_CONFIG["github"])
        self.assertIn("feishu", DEFAULT_CONFIG["notify"])
        self.assertIn("webhook", DEFAULT_CONFIG["notify"])


class TestLoggerReconfigure(unittest.TestCase):
    def test_reconfigure_resets_level(self):
        root = get_logger("gwatch", level="INFO", reconfigure=True)
        self.assertEqual(root.level, 20)  # logging.INFO
        root = get_logger("gwatch", level="DEBUG", reconfigure=True)
        self.assertEqual(root.level, 10)  # logging.DEBUG

    def test_configure_root_propagates_to_sub(self):
        with tempfile.TemporaryDirectory() as d:
            import logging
            configure_root(log_dir=d, level="DEBUG")
            sub = logging.getLogger("gwatch.engine")
            self.assertTrue(sub.propagate)
            # 子 logger 没有自己的 handler：日志透传到根
            self.assertEqual(len(sub.handlers), 0)
            # 根 logger 有 StreamHandler + RotatingFileHandler
            root = logging.getLogger("gwatch")
            self.assertGreaterEqual(len(root.handlers), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
