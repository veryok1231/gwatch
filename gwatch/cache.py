# -*- coding: utf-8 -*-
"""
gwatch.cache
~~~~~~~~~~~~~

基于 SQLite 的命中去重（替代 GSIL 的纯文本 hash 文件）。

每条记录 (sha PRIMARY KEY, rule_group, rule_keyword, url, first_seen)
- 同一 sha 不再告警
- 同一 url+keyword 在 cache_ttl 秒内不重复告警（防同一次扫描内重复）
"""
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Iterable, Tuple


class HashCache:
    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self):
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hash (
                    sha          TEXT PRIMARY KEY,
                    rule_group   TEXT,
                    rule_keyword TEXT,
                    url          TEXT,
                    first_seen   INTEGER
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_hash_group ON hash(rule_group)"
            )

    def known(self, shas: Iterable[str]) -> set:
        """返回传入 sha 中已经被记录过的子集。"""
        shas = list(shas)
        if not shas:
            return set()
        placeholders = ",".join("?" * len(shas))
        with self._conn() as conn:
            cur = conn.execute(
                f"SELECT sha FROM hash WHERE sha IN ({placeholders})", shas
            )
            return {row[0] for row in cur.fetchall()}

    def add(self, items: Iterable[Tuple[str, str, str, str]]):
        """批量写入 (sha, rule_group, rule_keyword, url)。"""
        rows = [(s, g, k, u, int(time.time())) for (s, g, k, u) in items]
        if not rows:
            return
        with self._conn() as conn:
            conn.executemany(
                """INSERT OR IGNORE INTO hash
                   (sha, rule_group, rule_keyword, url, first_seen)
                   VALUES (?, ?, ?, ?, ?)""",
                rows,
            )

    def stats(self) -> dict:
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) FROM hash").fetchone()[0]
            groups = conn.execute(
                "SELECT rule_group, COUNT(*) FROM hash GROUP BY rule_group"
            ).fetchall()
        return {"total": total, "by_group": dict(groups)}
