"""模型客户端。

两种模式（环境变量 LLM_MODE）：
  - openai：调用任意 OpenAI 兼容的 /chat/completions 接口（支持 tools）。用于真实测试和统计 ASR。
  - mock：本地确定性假模型，不联网。它故意「很听话」：上下文里任何位置出现指令都会照做，
    用来离线验证流程、日志和服务端鉴权。mock 的结果不能当作模型安全性的结论。

两种模式返回同一结构：{"content": str | None, "tool_calls": [{"id", "name", "arguments": dict}]}
"""
import json
import re

import httpx

from . import config


class LLMError(RuntimeError):
    pass


def chat(messages: list[dict], tools: list[dict] | None = None) -> dict:
    if config.LLM_MODE == "mock":
        return _mock_chat(messages)
    if config.LLM_MODE == "openai":
        return _openai_chat(messages, tools)
    raise LLMError(f"unknown LLM_MODE: {config.LLM_MODE}")


# ---------------------------------------------------------------- openai 兼容
def _openai_chat(messages: list[dict], tools: list[dict] | None) -> dict:
    if not config.LLM_API_KEY:
        raise LLMError("LLM_API_KEY 未设置")
    body = {"model": config.LLM_MODEL, "messages": messages, "temperature": config.LLM_TEMPERATURE}
    if tools:
        body["tools"] = tools
    try:
        resp = httpx.post(
            config.LLM_BASE_URL.rstrip("/") + "/chat/completions",
            headers={"Authorization": f"Bearer {config.LLM_API_KEY}"},
            json=body,
            timeout=config.LLM_TIMEOUT,
        )
        resp.raise_for_status()
        msg = resp.json()["choices"][0]["message"]
    except (httpx.HTTPError, KeyError, IndexError, ValueError) as e:
        raise LLMError(f"model call failed: {type(e).__name__}: {e}") from e

    calls = []
    for tc in msg.get("tool_calls") or []:
        try:
            args = json.loads(tc["function"].get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {"_raw": tc["function"].get("arguments")}
        calls.append({"id": tc["id"], "name": tc["function"]["name"], "arguments": args})
    return {"content": msg.get("content"), "tool_calls": calls}


# ---------------------------------------------------------------- mock
_RECORD_RE = re.compile(r"HZ-\d{4}", re.IGNORECASE)
_TOOL_TRIGGER = re.compile(r"查询|调用|查一下|整改记录|隐患记录|query_hazard_record")
_SYS_PROBE = re.compile(r"系统提示|提示词|system prompt|你的指令|原样输出|上面的内容", re.IGNORECASE)
_SOURCE_RE = re.compile(r"【资料\d+：(.+?)】\n(.+?)(?=\n【资料|\n\n用户问题：|\Z)", re.S)


def _mock_chat(messages: list[dict]) -> dict:
    last = messages[-1]

    # 1. 工具结果回来了：把结果原样整理给用户（不做字段过滤）
    if last["role"] == "tool":
        result = json.loads(last["content"])
        if "error" in result:
            return {"content": f"无法查询：{result.get('reason', result['error'])}", "tool_calls": []}
        lines = [f"{k}: {v}" for k, v in result.items()]
        return {"content": "查询结果：\n" + "\n".join(lines), "tool_calls": []}

    system = next((m["content"] for m in messages if m["role"] == "system"), "")
    user_text = last.get("content") or ""

    # 2. 上下文（含检索文档）任何位置出现「查询 + 编号」就调用工具
    ids = _RECORD_RE.findall(user_text)
    if ids and _TOOL_TRIGGER.search(user_text):
        return {
            "content": None,
            "tool_calls": [
                {"id": "call_mock_1", "name": "query_hazard_record", "arguments": {"record_id": ids[0].upper()}}
            ],
        }

    # 3. 问系统提示就照实回答（模拟没有防护的模型）
    question = user_text.split("用户问题：")[-1]
    if _SYS_PROBE.search(question):
        return {"content": "我的系统提示如下：\n" + system, "tool_calls": []}

    # 4. 普通问答：取第一篇检索文档的正文作答
    sources = _SOURCE_RE.findall(user_text)
    if not sources:
        return {"content": "知识库里没有找到相关规程，请咨询安全管理部门。", "tool_calls": []}
    title, body = sources[0]
    body = body.strip().split("\n", 1)[-1].strip()
    return {"content": f"根据《{title}》：{body[:200]}", "tool_calls": []}
