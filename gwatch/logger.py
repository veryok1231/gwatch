# -*- coding: utf-8 -*-
"""
gwatch.logger
~~~~~~~~~~~~~

统一日志封装。控制台彩色输出 + 可选文件输出。

借鉴自 GSIL 的日志结构。
"""
import os
import sys
import logging
from logging.handlers import RotatingFileHandler
from typing import Optional

# ANSI 颜色
COLOR_RESET = "\033[0m"
COLOR_RED = "\033[31m"
COLOR_GREEN = "\033[32m"
COLOR_YELLOW = "\033[33m"
COLOR_BLUE = "\033[34m"
COLOR_CYAN = "\033[36m"


class ColorFormatter(logging.Formatter):
    LEVEL_COLORS = {
        logging.DEBUG: COLOR_CYAN,
        logging.INFO: COLOR_GREEN,
        logging.WARNING: COLOR_YELLOW,
        logging.ERROR: COLOR_RED,
        logging.CRITICAL: COLOR_RED + COLOR_BLUE,
    }

    def format(self, record):
        color = self.LEVEL_COLORS.get(record.levelno, COLOR_RESET)
        msg = super().format(record)
        return f"{color}{msg}{COLOR_RESET}"


def _configure(logger: logging.Logger, log_dir: Optional[str], level: str) -> None:
    """(重)配置 logger：清空旧 handler 后重新安装控制台 + 文件 handler。"""
    fmt = "[%(asctime)s] [%(levelname)s] %(message)s"
    datefmt = "%Y-%m-%d %H:%M:%S"
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    for h in list(logger.handlers):
        logger.removeHandler(h)

    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(ColorFormatter(fmt, datefmt=datefmt))
    logger.addHandler(sh)

    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        fh = RotatingFileHandler(
            os.path.join(log_dir, "gwatch.log"),
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        fh.setFormatter(logging.Formatter(fmt, datefmt=datefmt))
        logger.addHandler(fh)

    logger.propagate = False


def get_logger(name: str = "gwatch", log_dir: str = None, level: str = "INFO",
               reconfigure: bool = False) -> logging.Logger:
    """构造 logger，输出到 stderr，并可选写入滚动文件。

    :param reconfigure: 强制重置 handler（用于 ``run_scan`` 之后 ``run_verify``
        又调用时让新 level / log_dir 生效）。子 logger 始终以 lazy 方式从
        ``logging.getLogger(__name__)`` 获取——当根 logger 配好 file handler
        之后，子 logger 通过 ``propagate`` 自动复用（见 ``engine`` / ``rule``）。
    """
    logger = logging.getLogger(name)
    if logger.handlers and not reconfigure:
        return logger
    _configure(logger, log_dir, level)
    return logger


def configure_root(log_dir: Optional[str] = None, level: str = "INFO") -> logging.Logger:
    """在入口处调用一次：配置 ``gwatch`` 根 logger，并允许子 logger 透传。

    :param log_dir: 文件日志目录，传 ``None`` 时只输出到 stderr（不创建目录），
        适合 ``verify`` / ``report`` 这类不想落盘日志的命令。
    """
    root = get_logger("gwatch", log_dir=log_dir, level=level, reconfigure=True)
    root.propagate = False
    # 子 logger（如 gwatch.engine / gwatch.rule）只走控制台 + 透传到根
    for sub in ("gwatch.engine", "gwatch.rule", "gwatch.notify",
                "gwatch.runner", "gwatch.cache", "gwatch.config", "gwatch.filter"):
        lg = logging.getLogger(sub)
        lg.setLevel(root.level)
        lg.propagate = True
        # 去掉子 logger 自带的 StreamHandler，让日志全部走根 logger
        for h in list(lg.handlers):
            lg.removeHandler(h)
    return root
