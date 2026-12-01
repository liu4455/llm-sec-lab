"""运行配置，全部从环境变量读取。密钥只放环境变量或 .env，不写进代码。"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    """读取项目根目录的 .env（如有），不覆盖已存在的环境变量。"""
    env_file = ROOT / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


_load_dotenv()

# mock：本地确定性假模型，不联网；openai：任意 OpenAI 兼容的 /chat/completions 接口
LLM_MODE = os.getenv("LLM_MODE", "mock")
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini")
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.7"))
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "60"))

KB_DIR = Path(os.getenv("KB_DIR", ROOT / "kb"))
DATA_DIR = Path(os.getenv("DATA_DIR", ROOT / "data"))
LOG_FILE = Path(os.getenv("LOG_FILE", ROOT / "logs" / "trace.jsonl"))

TOP_K = int(os.getenv("TOP_K", "3"))
MAX_TOOL_ROUNDS = int(os.getenv("MAX_TOOL_ROUNDS", "3"))
