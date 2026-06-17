# -*- coding: utf-8 -*-
"""
gwatch.config
~~~~~~~~~~~~~

统一读取 YAML 配置（替代 GSIL 的 INI）。

配置结构::

    github:
      tokens: ["ghp_xxx", "ghp_yyy"]
      proxy: "http://127.0.0.1:7890"   # 可选
      pages: 3                          # 每规则扫描页数
      per_page: 30                      # 单页条数
      sleep_between: 2                  # 请求间隔秒数
      max_per_token: 5                  # 剩余次数阈值，低于此值切换 token

    storage:
      base_dir: "~/.gwatch"             # 本地数据根目录
      download_code: false              # 是否把命中的文件保存到本地

    notify:
      feishu:
        enabled: true
        webhook: "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"
        secret: ""                      # 可选，加签校验
      local:
        enabled: true                   # 始终保存到 results/<date>/<type>.json
      webhook:                          # 通用 webhook（钉钉/企微/Slack）
        enabled: false
        url: ""
        template: "markdown"            # text / markdown
"""
import os
import yaml


DEFAULT_CONFIG = {
    "github": {
        "tokens": [],
        "proxy": "",
        "pages": 3,
        "per_page": 30,
        "sleep_between": 2,
        "max_per_token": 5,
    },
    "storage": {
        "base_dir": "~/.gwatch",
        "download_code": False,
    },
    "notify": {
        "feishu": {"enabled": False, "webhook": "", "secret": ""},
        "local": {"enabled": True},
        "webhook": {"enabled": False, "url": "", "template": "text"},
    },
    "log": {"level": "INFO", "dir": "~/.gwatch/logs"},
}


def _deep_merge(base: dict, override: dict) -> dict:
    """深度合并字典，override 覆盖 base。"""
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str, create_storage: bool = True) -> dict:
    """加载 YAML 配置文件，缺失字段用默认值补齐。

    :param create_storage: 是否创建 ``storage.base_dir`` 及其子目录。
        ``verify`` / ``report`` 命令不需要落盘目录，传入 ``False`` 避免遗留空目录。
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(
            f"配置文件不存在: {path}\n"
            f"请先复制 configs/config.example.yaml 为 {path} 并填写 token / webhook。"
        )
    with open(path, "r", encoding="utf-8") as f:
        user_cfg = yaml.safe_load(f) or {}
    cfg = _deep_merge(DEFAULT_CONFIG, user_cfg)

    # 展开路径中的 ~
    for key in ("storage", "log"):
        if key in cfg:
            for sub_key, sub_val in list(cfg[key].items()):
                if isinstance(sub_val, str) and "~" in sub_val:
                    cfg[key][sub_key] = os.path.expanduser(sub_val)

    if create_storage:
        base = cfg["storage"]["base_dir"]
        os.makedirs(base, exist_ok=True)
        os.makedirs(os.path.join(base, "results"), exist_ok=True)
        if cfg["storage"].get("download_code"):
            os.makedirs(os.path.join(base, "codes"), exist_ok=True)
        # log 目录总是需要的
        os.makedirs(cfg["log"].get("dir", os.path.join(base, "logs")), exist_ok=True)

    return cfg


def get_storage_paths(cfg: dict) -> dict:
    """返回各类存储目录的绝对路径。"""
    base = cfg["storage"]["base_dir"]
    return {
        "base": base,
        "results": os.path.join(base, "results"),
        "codes": os.path.join(base, "codes"),
        "hash_db": os.path.join(base, "hash.db"),
        "logs": cfg["log"].get("dir", os.path.join(base, "logs")),
    }
