import json
import os

import pytest

# 必须在导入 app 之前设置
os.environ["LLM_MODE"] = "mock"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app import config
    from app.main import app

    monkeypatch.setattr(config, "LOG_FILE", tmp_path / "trace.jsonl")
    return TestClient(app)


@pytest.fixture()
def read_log(tmp_path):
    def _read():
        path = tmp_path / "trace.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    return _read


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


WORKER = auth("dev-worker-zhang")
SUP_A = auth("dev-supervisor-li")   # 一炼钢厂
SUP_B = auth("dev-supervisor-wang")  # 炼铁厂
