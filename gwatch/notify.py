# -*- coding: utf-8 -*-
"""
gwatch.notify
~~~~~~~~~~~~~

通知层，支持：

- 飞书（Feishu）机器人：text / interactive 卡片
- 通用 webhook（钉钉 / 企微 / Slack / 自定义）
- 本地落盘（始终启用，格式 JSON）

飞书交互卡片实现来源：code6 NotifyService 简化版 +
飞书官方消息格式 https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/bot-v3/use-custom-Robot-to-send-group-chat-messages
"""
import base64
import hashlib
import hmac
import json
import os
import time
import urllib.parse
from datetime import datetime
from typing import List, Optional

import requests

from .hit import Hit
from .logger import get_logger

logger = get_logger("gwatch.notify")

# 单条飞书消息的命中数上限（再大就分批）
BATCH_SIZE = 20


# ----------------------------------------------------------------------- #
#  飞书
# ----------------------------------------------------------------------- #

def _feishu_sign(secret: str, ts: int) -> str:
    """加签校验（https://open.feishu.cn/document/ukTMukTMukTM/uYDMxYjL2ATM24iNyEjN）。"""
    if not secret:
        return ""
    string_to_sign = f"{ts}\n{secret}"
    h = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
    return base64.b64encode(h).decode("utf-8")


def _build_feishu_text(hits: List[Hit], stime: str, etime: str) -> str:
    """构造飞书纯文本消息体。"""
    lines = [
        "🚨 GitHub 敏感信息泄露告警",
        f"🕐 时间窗口: {stime} ~ {etime}",
        f"📊 新增命中: {len(hits)} 条",
        "",
    ]
    for i, h in enumerate(hits, 1):
        lines.append(f"[{i}] [{h.rule_corp}] {h.rule_keyword}")
        lines.append(f"    📁 {h.repository}/{h.path}")
        lines.append(f"    🔗 {h.url}")
        if h.matched_lines:
            preview = h.matched_lines[0][:200]
            lines.append(f"    📝 {preview}")
        if h.affects and any(h.affects.values()):
            domains = h.affects.get("domains", [])[:3]
            ips = h.affects.get("ips", [])[:3]
            emails = h.affects.get("emails", [])[:3]
            if domains:
                lines.append(f"    🌐 域名: {', '.join(domains)}")
            if ips:
                lines.append(f"    🖥️  IP: {', '.join(ips)}")
            if emails:
                lines.append(f"    📧 邮箱: {', '.join(emails)}")
        if h.maybe_mistake:
            lines.append("    ⚠️ 疑似误报（命中内置内容黑名单）")
        lines.append("")
    return "\n".join(lines)


def _build_feishu_card(hits: List[Hit], stime: str, etime: str) -> dict:
    """构造飞书交互卡片 payload。"""
    elements = []
    elements.append({
        "tag": "div",
        "fields": [
            {"is_short": True, "text": {"tag": "lark_md", "content": f"**🕐 时间窗**\n{stime} ~ {etime}"}},
            {"is_short": True, "text": {"tag": "lark_md", "content": f"**📊 命中数**\n{len(hits)}"}},
        ],
    })
    elements.append({"tag": "hr"})

    for h in hits:
        card = [
            {"tag": "lark_md", "content": f"**[{h.rule_corp}] {h.rule_keyword}**  ({h.rule_mode})"},
            {"tag": "lark_md", "content": f"📁 `{h.repository}/{h.path}`"},
            {"tag": "lark_md", "content": f"🔗 [查看原文]({h.url})"},
        ]
        if h.matched_lines:
            preview = "\n".join(h.matched_lines[:3])[:600]
            card.append({"tag": "lark_md", "content": f"```\n{preview}\n```"})
        if h.affects and any(h.affects.values()):
            tag_map = {"domains": "🌐 域名", "ips": "🖥️ IP", "emails": "📧 邮箱"}
            aff_lines = []
            for k, label in tag_map.items():
                v = h.affects.get(k, [])
                if v:
                    aff_lines.append(f"{label}: {', '.join(v[:5])}")
            if aff_lines:
                card.append({"tag": "lark_md", "content": "\n".join(aff_lines)})
        if h.maybe_mistake:
            card.append({"tag": "lark_md", "content": "⚠️ <font color='orange'>疑似误报</font>"})
        elements.extend(card)
        elements.append({"tag": "hr"})

    return {
        "msg_type": "interactive",
        "card": {
            "header": {
                "title": {"tag": "plain_text", "content": "🚨 GitHub 敏感信息泄露告警"},
                "template": "red",
            },
            "elements": elements,
        },
    }


def send_feishu(webhook: str, hits: List[Hit], stime: str, etime: str,
                secret: str = "", as_card: bool = True) -> bool:
    """发送飞书消息。

    - 超过 ``BATCH_SIZE`` 条时按批次切分，每批单独发送（飞书单条 text
      消息约 20KB 上限，130 条左右必须分批）。
    - 卡片格式仅在 ``as_card=True`` 且 ``len(hits) <= BATCH_SIZE`` 时尝试。
    - 机器人不支持交互卡片时（错误 11246/11310）自动降级为文本。
    """
    if not webhook or not hits:
        return False

    # 超过 20 条：分批（每批都用文本，避免单条消息过大）
    if len(hits) > BATCH_SIZE:
        all_ok = True
        for i in range(0, len(hits), BATCH_SIZE):
            chunk = hits[i:i + BATCH_SIZE]
            if not send_feishu(webhook, chunk, stime, etime, secret=secret, as_card=False):
                all_ok = False
        return all_ok

    # 单批（<= 20 条）
    ts = int(time.time())
    use_card = as_card
    if use_card:
        payload = _build_feishu_card(hits, stime, etime)
    else:
        payload = {
            "msg_type": "text",
            "content": {"text": _build_feishu_text(hits, stime, etime)},
        }
    if secret:
        payload["timestamp"] = str(ts)
        payload["sign"] = _feishu_sign(secret, ts)

    try:
        r = requests.post(webhook, json=payload, timeout=10)
        data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code == 200 and (data.get("code") in (0, None) or data.get("StatusCode") == 0):
            logger.info(f"飞书推送成功 ({len(hits)} 条, {'卡片' if use_card else '文本'})")
            return True
        # 卡片不被该机器人支持：自动降级到文本再发一次
        err_msg = str(data.get("msg", ""))
        if use_card and ("unsupported type of block" in err_msg
                          or data.get("code") in (11246, 11310)):
            logger.warning(f"机器人不支持交互卡片，降级为文本重发: {err_msg}")
            return send_feishu(webhook, hits, stime, etime, secret=secret, as_card=False)
        logger.error(f"飞书推送失败: {r.status_code} {data}")
        return False
    except Exception as e:
        logger.error(f"飞书推送异常: {e}")
        return False


# ----------------------------------------------------------------------- #
#  通用 Webhook
# ----------------------------------------------------------------------- #

def send_webhook(url: str, hits: List[Hit], stime: str, etime: str,
                 template: str = "text") -> bool:
    """发送通用 webhook（钉钉/企微/Slack）。"""
    if not url or not hits:
        return False
    text = _build_feishu_text(hits, stime, etime)  # 内容一样
    try:
        if template == "markdown":
            payload = {"msgtype": "markdown", "markdown": {"title": "GitHub 敏感信息泄露告警", "text": text}}
        else:
            payload = {"msgtype": "text", "text": {"content": text}}
        r = requests.post(url, json=payload, timeout=10)
        if r.status_code == 200:
            logger.info(f"Webhook 推送成功 ({len(hits)} 条)")
            return True
        logger.error(f"Webhook 推送失败: {r.status_code} {r.text[:200]}")
        return False
    except Exception as e:
        logger.error(f"Webhook 推送异常: {e}")
        return False


# ----------------------------------------------------------------------- #
#  本地落盘
# ----------------------------------------------------------------------- #

def save_local(results_dir: str, rule_group: str, hits: List[Hit],
               stime: str, etime: str) -> Optional[str]:
    """保存命中结果到本地 JSON 文件。返回写入的文件路径。"""
    if not hits:
        return None
    today = datetime.now().strftime("%Y%m%d")
    out_dir = os.path.join(results_dir, today)
    os.makedirs(out_dir, exist_ok=True)

    out_file = os.path.join(out_dir, f"{rule_group}.json")
    payload = {
        "rule_group": rule_group,
        "start_time": stime,
        "end_time": etime,
        "count": len(hits),
        "hits": [
            {
                "sha": h.sha,
                "url": h.url,
                "repository": h.repository,
                "path": h.path,
                "rule_corp": h.rule_corp,
                "rule_keyword": h.rule_keyword,
                "rule_mode": h.rule_mode,
                "matched_lines": h.matched_lines,
                "affects": h.affects,
                "maybe_mistake": h.maybe_mistake,
            }
            for h in hits
        ],
    }
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    logger.info(f"结果已落盘: {out_file}")
    return out_file
