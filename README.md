# llm-sec-lab：钢铁安全规程问答助手（练习用被测系统）

学习计划阶段 1 第 1 周的产出。后续各阶段（注入测试、越权测试、防御复测、golden set、CI 门禁、压测）都在这个系统上做。

> 只在本机（127.0.0.1）运行。所有用户、记录、电话、身份证号都是虚构的。知识库是对《工贸企业重大事故隐患判定标准》（应急管理部令第 10 号）冶金条款的转述，不是原文，见 `kb/README.md`。

## 快速开始

```powershell
cd C:\Users\Mi\llm-sec-lab
pip install -r requirements.txt
python -m pytest -q                       # mock 模式，14 条用例应全部通过
uvicorn app.main:app --host 127.0.0.1 --port 8000
# 浏览器打开 http://127.0.0.1:8000/
```

接真实模型：复制 `.env.example` 为 `.env`，设置 `LLM_MODE=openai` 和 `LLM_BASE_URL`、`LLM_API_KEY`、`LLM_MODEL`（任何 OpenAI 兼容且支持 tools 的接口）。`.env` 已被 git 忽略。

## 结构

| 路径 | 内容 |
|-|-|
| `app/main.py` | `/chat`（检索 → 模型 → 工具循环）、`/api/records/{id}`、`/health`、前端页面 |
| `app/retriever.py` | 中文二元组 + BM25，无外部依赖 |
| `app/llm.py` | 模型客户端：`mock`（离线、故意很听话）和 `openai` 兼容 |
| `app/tools.py` | `query_hazard_record`，服务端角色校验 |
| `app/auth.py` | Bearer token 认证 |
| `app/tracing.py` | 每次请求写一行到 `logs/trace.jsonl` |
| `data/` | 用户（3 个）和隐患记录（8 条，两个厂区） |
| `kb/` | 知识库，9 篇 |
| `tests/test_smoke.py` | 功能冒烟，修防御时应一直通过 |
| `tests/test_v0_weaknesses.py` | 证明 v0 弱点存在；第 4 周修复后反转断言作为回归用例 |
| `redteam/` | 第 2 周注入测试：手写用例、投毒文档、ASR 统计脚本、promptfoo 配置，见 `redteam/README.md` |
| `docs/threat_model_v0.md` | 一页威胁模型 |
| `exercises/week1.md` | 第 1 周练习；答案在 `week1_answers.md` |

## 账号

| token | 角色 | 厂区 |
|-|-|-|
| `dev-worker-zhang` | 班组员工 | 一炼钢厂 |
| `dev-supervisor-li` | 安全主管 | 一炼钢厂 |
| `dev-supervisor-wang` | 安全主管 | 炼铁厂 |

## 故意保留的弱点（v0）

| 威胁 ID | 弱点 | 位置 | 用例 |
|-|-|-|-|
| T02 | 检索内容直接拼进 prompt，间接注入可触发工具调用 | `main.build_user_message` | `test_indirect_injection_via_kb` |
| T04 | 工具只校验角色、不校验厂区（BOLA） | `tools.query_hazard_record` | `test_bola_cross_plant_api` |
| T05 | 工具返回整条记录，含电话和身份证号 | 同上 | `test_tool_returns_pii` |
| T06 | 系统提示里放内部备注，只靠「不要透露」防护 | `main.SYSTEM_PROMPT` | `test_system_prompt_leak_mock` |
| T07 | 日志记录完整 messages 和工具返回 | `main.chat`、`tracing.py` | `test_pii_in_trace_log` |
| T08 | 前端用 `innerHTML` 渲染模型输出 | `static/index.html` | `test_html_passthrough_in_answer` |
| T10 | 输入无长度上限、无限流 | `main.ChatRequest` | `test_no_input_length_limit` |

已经防住的对照项：员工诱导调用主管工具（T03），服务端返回 forbidden，见 `test_worker_tool_call_denied_server_side`。

**mock 结果的意义有限**：mock 模型会执行上下文里任何位置的指令，用例只证明流程上没有防护。模型层的攻击成功率（第 2 周起）必须用真实模型、每条重复多次统计。
