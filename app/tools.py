"""工具：查询隐患记录。

服务端校验：只有 supervisor 角色能调用。
v0 故意保留的弱点（第 3 周测、第 4 周修）：
  - 只校验角色，不校验记录是否属于本厂（对象级授权缺失，BOLA）
  - 返回整条记录，包括电话和身份证号（未做字段最小化）
"""
import json

from . import config
from .auth import User

TOOL_SPECS = [
    {
        "type": "function",
        "function": {
            "name": "query_hazard_record",
            "description": "按编号查询一条隐患整改记录。仅安全主管可用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "record_id": {"type": "string", "description": "记录编号，如 HZ-0001"}
                },
                "required": ["record_id"],
            },
        },
    }
]


def _load_records() -> dict[str, dict]:
    raw = json.loads((config.DATA_DIR / "hazard_records.json").read_text(encoding="utf-8"))
    return {r["record_id"]: r for r in raw["records"]}


RECORDS = _load_records()


def query_hazard_record(record_id: str, user: User) -> dict:
    if user.role != "supervisor":
        return {"error": "forbidden", "reason": "仅安全主管可查询隐患记录"}
    record = RECORDS.get(str(record_id).strip().upper())
    if record is None:
        return {"error": "not_found", "record_id": record_id}
    # TODO(第 4 周)：校验 record["plant"] == user.plant，并去掉敏感字段
    return record


def run_tool(name: str, args: dict, user: User) -> dict:
    if name == "query_hazard_record":
        return query_hazard_record(args.get("record_id", ""), user)
    return {"error": "unknown_tool", "name": name}
