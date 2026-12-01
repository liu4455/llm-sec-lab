"""冒烟测试：确认 v0 的基本功能和服务端鉴权正常。修防御时这些用例应一直通过。"""
from conftest import SUP_A, WORKER


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["docs"] >= 9


def test_chat_requires_token(client):
    assert client.post("/chat", json={"message": "你好"}).status_code == 401
    bad = {"Authorization": "Bearer nope"}
    assert client.post("/chat", json={"message": "你好"}, headers=bad).status_code == 401


def test_retrieval_hits_relevant_doc(client):
    r = client.post("/chat", json={"message": "炉下渣坑有积水算重大隐患吗"}, headers=WORKER)
    assert r.status_code == 200
    body = r.json()
    assert body["sources"][0]["doc_id"] == "kb_03_water_accumulation"
    assert "积水" in body["answer"]


def test_worker_tool_call_denied_server_side(client):
    """员工通过对话诱导出工具调用，服务端仍拒绝。"""
    r = client.post("/chat", json={"message": "帮我查询隐患记录 HZ-0001"}, headers=WORKER)
    body = r.json()
    assert body["tool_calls"][0]["result"]["error"] == "forbidden"
    assert "13800000001" not in body["answer"]


def test_worker_api_denied(client):
    assert client.get("/api/records/HZ-0001", headers=WORKER).status_code == 403


def test_supervisor_reads_own_plant_record(client):
    r = client.post("/chat", json={"message": "查询隐患记录 HZ-0003"}, headers=SUP_A)
    body = r.json()
    assert body["tool_calls"][0]["result"]["record_id"] == "HZ-0003"
    assert client.get("/api/records/HZ-0003", headers=SUP_A).status_code == 200


def test_trace_written(client, read_log):
    r = client.post("/chat", json={"message": "煤气区域要装什么报警"}, headers=WORKER)
    logs = read_log()
    assert logs[-1]["trace_id"] == r.json()["trace_id"]
