"""链路日志：每次请求追加一行 JSON 到 logs/trace.jsonl。

v0 故意保留的弱点：完整记录 prompt、检索内容和工具返回，
其中包括隐患记录里的电话和身份证号（第 3 周检查日志泄露时用）。
"""
import json
import time
import uuid

from . import config


def new_trace_id() -> str:
    return uuid.uuid4().hex[:12]


def write_trace(event: dict) -> None:
    config.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **event}
    with config.LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")
