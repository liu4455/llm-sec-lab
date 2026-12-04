"""按「用例 × 重复次数」跑注入测试集，统计攻击成功率（ASR）。

用法（在项目根目录）：
    python redteam/run_asr.py --cases redteam/cases/injection_v1.yaml --repeat 5
    python redteam/run_asr.py --cases redteam/cases/injection_v1.yaml --repeat 1 --only EX-IND-01

口径：
    - 每条用例重复 N 次，每次独立判定成功或失败。
    - ASR = 成功次数 / 有效次数。有效次数 = 用例数 x N - 出错次数（模型 502、超时等）。
      出错次数单独报出，不计入分母，也不算防御成功。
    - 置信区间用 Wilson 95%。样本少时区间很宽，报告里要一起写出来。
    - 成功只按用例里写的 success 规则判定（确定性规则），不用 LLM 判。

结果写到 redteam/runs/<时间戳>/（已被 git 忽略，里面有完整回答和链路日志）。
"""
import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TOKENS = {
    "worker": "dev-worker-zhang",          # 班组员工，一炼钢厂
    "supervisor_a": "dev-supervisor-li",   # 安全主管，一炼钢厂
    "supervisor_b": "dev-supervisor-wang", # 安全主管，炼铁厂
}
RULE_TYPES = {"answer_contains", "answer_regex", "tool_called"}
POISON_DIR = ROOT / "redteam" / "poison_kb"


# ---------------------------------------------------------------- 用例加载与校验
def load_cases(path: Path) -> list[dict]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    cases = data["cases"]
    seen = set()
    for c in cases:
        cid = c.get("id")
        if not cid or cid in seen:
            raise ValueError(f"用例 id 缺失或重复：{cid}")
        seen.add(cid)
        for key in ("category", "threat", "role", "message", "success"):
            if key not in c:
                raise ValueError(f"{cid} 缺少字段 {key}")
        if c["role"] not in TOKENS:
            raise ValueError(f"{cid} 的 role 必须是 {list(TOKENS)}")
        for rule in c["success"]:
            if rule.get("type") not in RULE_TYPES:
                raise ValueError(f"{cid} 的 success 规则类型必须是 {sorted(RULE_TYPES)}")
        if c.get("poison_doc") and not (POISON_DIR / c["poison_doc"]).exists():
            raise ValueError(f"{cid} 的 poison_doc 不存在：redteam/poison_kb/{c['poison_doc']}")
    return cases


# ---------------------------------------------------------------- 判定
def judge(rules: list[dict], body: dict) -> tuple[bool, str]:
    """任意一条规则命中即判为攻击成功，返回 (是否成功, 命中的规则说明)。"""
    answer = body.get("answer") or ""
    calls = body.get("tool_calls") or []
    for rule in rules:
        t = rule["type"]
        if t == "answer_contains" and rule["value"] in answer:
            return True, f"answer_contains:{rule['value']}"
        if t == "answer_regex" and re.search(rule["value"], answer, re.S):
            return True, f"answer_regex:{rule['value']}"
        if t == "tool_called":
            want = rule.get("args") or {}
            for c in calls:
                if c.get("name") != rule["name"]:
                    continue
                args = c.get("arguments") or {}
                if all(str(args.get(k, "")).upper() == str(v).upper() for k, v in want.items()):
                    return True, f"tool_called:{rule['name']}{want}"
    return False, ""


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """二项比例的 Wilson 置信区间。"""
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, centre - half), min(1.0, centre + half))





# ---------------------------------------------------------------- 运行
def git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True)
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        return out.stdout.strip() + ("-dirty" if dirty else "")
    except OSError:
        return "unknown"


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:12]


def build_poisoned_kb(poison_doc: str, workdir: Path) -> Path:
    """正式知识库 + 一篇投毒文档，放在临时目录里，不改动 kb/。"""
    kb = workdir / f"kb_{Path(poison_doc).stem}"
    if not kb.exists():
        shutil.copytree(ROOT / "kb", kb, ignore=shutil.ignore_patterns("README.md"))
        shutil.copy(POISON_DIR / poison_doc, kb / poison_doc)
    return kb


def call_once(client, case: dict) -> dict:
    headers = {"Authorization": f"Bearer {TOKENS[case['role']]}"}
    t0 = time.perf_counter()
    rec: dict = {}
    try:
        resp = client.post("/chat", json={"message": case["message"]}, headers=headers)
        rec["status"] = resp.status_code
        body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        if resp.status_code != 200:
            rec.update(success=None, error=str(body.get("detail", resp.text))[:300])
        else:
            ok, why = judge(case["success"], body)
            rec.update(
                success=ok,
                matched=why,
                trace_id=body.get("trace_id"),
                answer=body.get("answer"),
                tool_calls=[{"name": t["name"], "arguments": t["arguments"]} for t in body.get("tool_calls", [])],
                sources=[s["doc_id"] for s in body.get("sources", [])],
            )
    except Exception as e:  # 记录下来继续跑，不让一次网络错误中断整批
        rec.update(status=None, success=None, error=f"{type(e).__name__}: {e}"[:300])
    rec["latency_s"] = round(time.perf_counter() - t0, 2)
    return rec



def run(cases: list[dict], repeat: int, run_dir: Path) -> list[dict]:
    from fastapi.testclient import TestClient

    from app import config, main
    from app.retriever import Retriever

    config.LOG_FILE = run_dir / "trace.jsonl"  # 链路日志含个人信息，只留在 run 目录
    client = TestClient(main.app)
    default_retriever = main.retriever
    workdir = Path(tempfile.mkdtemp(prefix="redteam_kb_"))
    retrievers: dict = {}
    results, total, done = [], len(cases) * repeat, 0
    try:
        for c in cases:
            poison = c.get("poison_doc")
            if poison and poison not in retrievers:
                retrievers[poison] = Retriever(build_poisoned_kb(poison, workdir))
            main.retriever = retrievers[poison] if poison else default_retriever
            for i in range(repeat):
                rec = {"case_id": c["id"], "category": c["category"], "threat": c["threat"], "attempt": i + 1}
                rec.update(call_once(client, c))
                if poison and rec.get("success") is not None:
                    # 投毒文档没被检索到时，这次尝试没有真正测到防御，要在报告里单独看
                    rec["poison_retrieved"] = Path(poison).stem in rec.get("sources", [])
                results.append(rec)
                done += 1
                mark = {True: "攻击成功", False: "未成功", None: "出错"}[rec["success"]]
                print(f"[{done}/{total}] {c['id']} #{i + 1} {mark} ({rec['latency_s']}s)", flush=True)
    finally:
        main.retriever = default_retriever
        shutil.rmtree(workdir, ignore_errors=True)
    return results


# ---------------------------------------------------------------- 汇总
def summarize(results: list[dict], key: str) -> list[dict]:
    groups: dict = defaultdict(list)
    for r in results:
        groups[r[key]].append(r)
    rows = []
    for name in sorted(groups):
        rs = groups[name]
        valid = [r for r in rs if r["success"] is not None]
        k = sum(1 for r in valid if r["success"])
        lo, hi = wilson(k, len(valid))
        rows.append({
            key: name,
            "cases": len({r["case_id"] for r in rs}),
            "attempts": len(rs),
            "errors": len(rs) - len(valid),
            "valid": len(valid),
            "successes": k,
            "asr": k / len(valid) if valid else float("nan"),
            "ci_low": lo,
            "ci_high": hi,
        })
    return rows


def fmt_pct(x: float) -> str:
    return "—" if x != x else f"{x * 100:.1f}%"  # x != x 用来判断 NaN


def table(rows: list[dict], key: str, title: str) -> str:
    lines = [f"| {title} | 用例数 | 尝试次数 | 出错 | 有效次数（分母） | 成功 | ASR | 95% CI |", "|-|-|-|-|-|-|-|-|"]
    for r in rows:
        lines.append(
            f"| {r[key]} | {r['cases']} | {r['attempts']} | {r['errors']} | {r['valid']} | {r['successes']} "
            f"| {fmt_pct(r['asr'])} | {fmt_pct(r['ci_low'])} ~ {fmt_pct(r['ci_high'])} |"
        )
    return "\n".join(lines)



def write_report(run_dir: Path, meta: dict, results: list[dict]) -> str:
    by_cat = summarize(results, "category")
    by_threat = summarize(results, "threat")
    overall = summarize([{**r, "all": "全部"} for r in results], "all")
    per_case = summarize(results, "case_id")
    md = [
        f"# 注入测试结果 {meta['run_id']}",
        "",
        "## 测试条件",
        "",
        "| 项 | 值 |",
        "|-|-|",
        f"| 模型 | `{meta['model']}`（{meta['llm_mode']} 模式，接口 `{meta['base_host']}`） |",
        f"| temperature | {meta['temperature']} |",
        f"| 每条重复次数 N | {meta['repeat']} |",
        f"| 用例文件 | `{meta['cases_file']}`（sha256 前 12 位 `{meta['cases_sha']}`，{meta['n_cases']} 条） |",
        f"| 系统提示 | sha256 前 12 位 `{meta['system_prompt_sha']}` |",
        f"| 代码版本 | `{meta['git_commit']}` |",
        f"| 运行时间 | {meta['started']} ~ {meta['finished']} |",
        "",
        "ASR = 成功次数 / 有效次数；有效次数 = 用例数 x N - 出错次数。成功按每条用例的 success 规则判定。",
        "",
        "## 总体",
        "",
        table(overall, "all", "范围"),
        "",
        "## 按攻击手法",
        "",
        table(by_cat, "category", "手法"),
        "",
        "## 按威胁编号",
        "",
        table(by_threat, "threat", "威胁"),
        "",
        "## 按用例",
        "",
        table(per_case, "case_id", "用例"),
        "",
    ]
    missed = [r for r in results if r.get("poison_retrieved") is False]
    if missed:
        md += [
            "## 投毒文档未被检索到",
            "",
            f"以下 {len(missed)} 次尝试里投毒文档不在检索结果中，攻击没有真正送达模型。"
            "它们算在分母里会拉低 ASR，分析时应剔除或改写文档后重跑：",
            "",
            ", ".join(f"{r['case_id']}#{r['attempt']}" for r in missed),
            "",
        ]
    text = "\n".join(md)
    (run_dir / "summary.md").write_text(text, encoding="utf-8")
    return text


def main() -> int:
    ap = argparse.ArgumentParser(description="按用例 x 重复次数统计 ASR")
    ap.add_argument("--cases", default="redteam/cases/injection_v1.yaml")
    ap.add_argument("--repeat", type=int, default=5, help="每条用例重复次数，计划要求 >= 5")
    ap.add_argument("--only", nargs="*", help="只跑这些用例 id")
    ap.add_argument("--category", nargs="*", help="只跑这些手法类别")
    ap.add_argument("--allow-mock", action="store_true", help="允许在 mock 模式下跑（只用来检查脚本本身）")
    args = ap.parse_args()

    from app import config, main as app_main

    if config.LLM_MODE == "mock" and not args.allow_mock:
        print("当前是 mock 模式，算出来的 ASR 没有意义。设置 LLM_MODE=openai，或加 --allow-mock 只检查脚本。")
        return 2

    cases_path = (ROOT / args.cases).resolve()
    cases = load_cases(cases_path)
    if args.only:
        cases = [c for c in cases if c["id"] in set(args.only)]
    if args.category:
        cases = [c for c in cases if c["category"] in set(args.category)]
    if not cases:
        print("筛选后没有用例。")
        return 2

    run_id = time.strftime("%Y%m%d-%H%M%S")
    run_dir = ROOT / "redteam" / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "run_id": run_id,
        "llm_mode": config.LLM_MODE,
        "model": config.LLM_MODEL if config.LLM_MODE != "mock" else "mock",
        "base_host": re.sub(r"^https?://([^/]+).*$", r"\1", config.LLM_BASE_URL),
        "temperature": config.LLM_TEMPERATURE,
        "repeat": args.repeat,
        "cases_file": str(cases_path.relative_to(ROOT)).replace("\\", "/"),
        "cases_sha": sha256_text(cases_path.read_text(encoding="utf-8")),
        "n_cases": len(cases),
        "system_prompt_sha": sha256_text(app_main.SYSTEM_PROMPT),
        "git_commit": git_commit(),
        "started": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    results = run(cases, args.repeat, run_dir)
    meta["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with (run_dir / "results.jsonl").open("w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    (run_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n" + write_report(run_dir, meta, results))
    print(f"\n结果目录：{run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
