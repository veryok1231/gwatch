# gwatch — GitHub 敏感信息泄露监控（CLI 版）

> 融合 **GSIL** · **GShark** · **Hawkeye** · **code6** 四款工具优点的命令行版 GitHub 监控工具。
> **无 Web 界面**，结果通过 **飞书机器人** 推送 + **本地 JSON 落盘** 双通道输出。

---

## ✨ 主要特性

| 来源 | 借鉴的亮点 |
|------|----------|
| **GSIL** | YAML 规则结构（公司→关键词→mode/ext）、4 种匹配模式、`hash` 去重、仓库/内容双层黑名单 |
| **GShark** | 自动 token 切换（`remaining<5`）、`BuildQuery` 拼装 `in:file` + extension/keyword 黑/白名单 |
| **Hawkeye** | 多 token 按 `rate_remaining` 排序、`affect` 资产提取（domain/ip/email）、命中去重 |
| **code6** | 飞书交互卡片推送、模板变量、支持钉钉/企微/Slack 通用 webhook |

- 🐍 纯 Python 3，零外部数据库（仅 SQLite 去重）
- 📟 命令行：`scan / verify / report / groups`
- 🪂 支持代理、HTTP 速率限制自动等待
- 🛡️ 内置误报黑名单（`github.io` 博客、`package.json`、爬虫项目等）

---

## 📁 目录结构

```
gwatch/
├── gwatch.py              # CLI 入口
├── requirements.txt
├── configs/
│   ├── config.example.yaml
│   └── rules.example.yaml
└── gwatch/
    ├── config.py          # YAML 配置加载
    ├── rule.py            # 规则定义与解析
    ├── filter.py          # 误报黑名单（仓库 / 内容 / 公共邮箱）
    ├── cache.py           # SQLite 命中去重
    ├── engine.py          # GitHub Code Search 扫描引擎
    ├── hit.py             # 命中数据类
    ├── notify.py          # 飞书 / Webhook / 本地落盘
    ├── runner.py          # 串联各模块的统一执行入口
    └── logger.py          # 彩色日志
```

---

## 🚀 快速开始

### 1. 安装依赖

```bash
cd /opt/info/gwatch
pip install -r requirements.txt
```

> 也可使用国内镜像加速：
> `pip install -i https://pypi.tuna.tsinghua.edu.cn/simple -r requirements.txt`

### 2. 准备配置

```bash
cp configs/config.example.yaml configs/config.yaml
cp configs/rules.example.yaml  configs/rules.yaml
# 编辑 configs/config.yaml：填入 GitHub Token、飞书 Webhook
# 编辑 configs/rules.yaml：编写自己的关键词规则
```

**获取 GitHub Token**：<https://github.com/settings/tokens> （勾选 `public_repo` 即可，不需要私有仓库权限）

**获取飞书 Webhook**：
1. 群机器人 → 添加机器人 → 自定义机器人
2. 安全设置可选「加签校验」或「IP 白名单」
3. 复制 Webhook 地址到 `config.yaml` 的 `notify.feishu.webhook`

### 3. 验证 Token

```bash
python3 gwatch.py verify
# 输出示例：
#   Token 后缀       状态     详情
#   -------------------------------------------------------
#   ...abcd          ✅ OK    remaining=4999/5000 reset=1700000000
#   ...efgh          ✅ OK    remaining=4989/5000 reset=1700000000
#   通过 2/2
```

### 4. 列出规则分组

```bash
python3 gwatch.py groups
# 规则分组：
#   - default
#   - mycorp
#   - demo
```

### 5. 执行扫描

```bash
# 扫描单个分组
python3 gwatch.py scan mycorp

# 扫描多个分组
python3 gwatch.py scan mycorp,default

# 扫描全部
python3 gwatch.py scan
```

控制台会输出进度；命中后会向飞书推送告警卡片，并在 `~/.gwatch/results/<日期>/<分组>.json` 保存全量结果。

### 6. 定时调度（crontab）

```bash
crontab -e
# 每小时跑一次 mycorp 分组
0 * * * *  cd /opt/info/gwatch && /usr/bin/python3 gwatch.py scan mycorp >> ~/.gwatch/cron.log 2>&1
# 每天 23:00 跑一遍所有分组
0 23 * * * cd /opt/info/gwatch && /usr/bin/python3 gwatch.py scan        >> ~/.gwatch/cron.log 2>&1
```

---

## 🧠 规则文件结构

```yaml
分组名:                  # 传给 `scan` 的参数
  公司/业务线:            # 自由命名，便于阅读
    "关键词1":           # 必填，可空格分隔多个；精确匹配加双引号
      mode: normal-match # 可选，默认 normal-match
      ext: java,go,yml   # 可选，默认全部后缀
    "AKIA":
      mode: only-match
      ext: env,yml,py
```

### 4 种匹配模式（与 GSIL 一致）

| mode | 行为 | 适用 |
|------|------|------|
| `normal-match`（默认） | 命中行 + 上下 3 行 | 内网域名、特征字符串 |
| `only-match` | 只返回命中行 | AccessKey 等「整行即证据」 |
| `full-match` | 返回文件前 200 行 | 配置文件整体泄漏 |
| `mail` | 邮箱提取 + 公共邮箱后缀过滤 | 邮箱地址发现 |

---

## 📲 飞书消息示例

> **🚨 GitHub 敏感信息泄露告警**
> 🕐 时间窗口: 2026-06-17 10:00:00 ~ 2026-06-17 10:05:00
> 📊 新增命中: 3 条
>
> **[公司A] example-internal.com**  (normal-match)
> 📁 `acme/configs/application.yml`
> 🔗 [查看原文](https://github.com/...)
> ```
> spring:
>   datasource:
>     url: jdbc:mysql://10.20.30.40:3306/example
>     username: admin
> ```
> 🌐 域名: example-internal.com
> 🖥️ IP: 10.20.30.40
> 📧 邮箱: leak@example-internal.com

---

## 📂 本地落盘格式

```
~/.gwatch/
├── results/
│   └── 20260617/
│       ├── mycorp.json
│       └── default.json
├── hash.db              # SQLite 去重库
├── codes/               # 可选：克隆的源文件
└── logs/gwatch.log
```

`results/<日期>/<分组>.json` 内容：

```json
{
  "rule_group": "mycorp",
  "start_time": "2026-06-17 10:00:00",
  "end_time":   "2026-06-17 10:05:00",
  "count": 3,
  "hits": [
    {
      "sha": "abc123...",
      "url": "https://github.com/...",
      "repository": "acme/configs",
      "path": "application.yml",
      "rule_corp": "公司A",
      "rule_keyword": "example-internal.com",
      "rule_mode": "normal-match",
      "matched_lines": ["..."],
      "affects": { "domains": ["..."], "ips": ["..."], "emails": ["..."] },
      "maybe_mistake": false
    }
  ]
}
```

---

## 🔧 高级用法

### 配置代理

```yaml
github:
  proxy: "http://127.0.0.1:7890"
```

### 自定义黑名单

```yaml
blacklist:
  repositories:    # 仓库路径命中即跳过
    - "myorg/test-repo"
    - "demo-"
  users:           # owner 命中即跳过
    - "spammer123"
  codes:           # 命中则标「疑似误报」但不丢弃
    - "example\\.com"
```

### 多通知通道并存

可同时启用飞书 + 钉钉/企微/Slack 通用 webhook：

```yaml
notify:
  feishu:
    enabled: true
    webhook: "https://open.feishu.cn/..."
  webhook:
    enabled: true
    url: "https://oapi.dingtalk.com/robot/send?access_token=..."
    template: "markdown"
```

### 飞书加签校验

如果飞书机器人开启了「签名校验」，把密钥填到：

```yaml
notify:
  feishu:
    secret: "SECxxxxxxxxxxxxxxxxxxxx"
```

工具会按官方算法生成 `timestamp` + `sign` 字段。

---

## 🆚 与四个参考项目的差异

| 维度 | GSIL | GShark | Hawkeye | code6 | **gwatch** |
|------|------|--------|---------|-------|-----------|
| 形态 | CLI 邮件 | Web+API+Scan | Web 任务 | Web 平台 | **纯 CLI** |
| 规则 | YAML | DB | DB | DB | **YAML** |
| Token 管理 | 多 token | 多 token + 自动切换 | 多 token + 排序 | DB 管理 | **多 token + 排序 + 切换** |
| 通知 | 邮件 | 邮件/微信 | 邮件/钉钉 | 6 通道 | **飞书 / Webhook / 本地** |
| 误报过滤 | 内置 regex | extension/keyword | 用户黑名单 | 用户白名单 | **内置 + 用户双层** |
| 资产提取 | — | — | domain/ip/email | — | **domain/ip/email** |
| 数据库 | 无 | MySQL | MongoDB | MySQL | **SQLite** |

---

## ❓ 常见问题

**Q: 没有命中？**
A: 先 `python3 gwatch.py verify` 确认 token 有效；再用 `mode: only-match` + 简单关键词（如 `"AKIA"`）做冒烟测试。

**Q: 飞书收不到？**
A: 飞书机器人需在「群设置 → 群机器人」中添加；自定义机器人的 webhook 才能用。检查 `config.yaml` 里的 webhook 完整复制。

**Q: 命中太多误报？**
A:
1. 关键词尽量加双引号做精确匹配
2. 启用 `blacklist.repositories` / `blacklist.codes` 过滤
3. 调小 `pages` 与 `per_page`

**Q: GitHub 返回 403 / secondary rate limit？**
A: 调大 `sleep_between`（建议 3~5 秒），或加 `proxy` 走多个出口 IP。

---

## 📜 License

MIT
