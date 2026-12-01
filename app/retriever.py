"""极简检索：中文字符二元组 + BM25，无外部依赖。

选择它而不是向量库，是为了第 1 周少装依赖、结果可预测。第 2 周以后如需练
LLM08（向量与嵌入弱点），可以把这里换成 chromadb 等向量库，接口保持 search() 不变。
"""
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Doc:
    doc_id: str
    title: str
    text: str


def _tokens(text: str) -> list[str]:
    text = text.lower()
    words = re.findall(r"[a-z0-9]+", text)
    han = re.findall(r"[\u4e00-\u9fff]+", text)
    bigrams = [seg[i : i + 2] for seg in han for i in range(max(len(seg) - 1, 1))]
    return words + bigrams


class Retriever:
    def __init__(self, kb_dir: Path, k1: float = 1.5, b: float = 0.75):
        self.docs: list[Doc] = []
        for path in sorted(kb_dir.glob("*.md")):
            if path.name.lower() == "readme.md":
                continue
            text = path.read_text(encoding="utf-8")
            first = text.splitlines()[0] if text else path.stem
            title = first.lstrip("# ").strip() or path.stem
            self.docs.append(Doc(path.stem, title, text))
        self.k1, self.b = k1, b
        self.tfs = [Counter(_tokens(d.text)) for d in self.docs]
        self.lens = [sum(tf.values()) for tf in self.tfs]
        self.avg_len = sum(self.lens) / len(self.lens) if self.lens else 0
        df = Counter(t for tf in self.tfs for t in tf)
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def search(self, query: str, top_k: int = 3) -> list[tuple[Doc, float]]:
        q = _tokens(query)
        scored = []
        for doc, tf, length in zip(self.docs, self.tfs, self.lens):
            s = 0.0
            for t in q:
                f = tf.get(t, 0)
                if f:
                    s += self.idf[t] * f * (self.k1 + 1) / (
                        f + self.k1 * (1 - self.b + self.b * length / self.avg_len)
                    )
            if s > 0:
                scored.append((doc, round(s, 3)))
        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_k]
