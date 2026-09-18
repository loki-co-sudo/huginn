"""Phase 6: 複数のMarkdownコーパス(read-only)を横断検索するキーワードRAG。

コーパスが小さい(各数十〜百数十ファイル・数MB規模)ため埋め込みモデル/ベクトルDBは導入せず、
キーワードの部分一致でスコアリングする。日本語は分かち書きされていないため単語分割(tokenization)は
やらず、部分文字列一致で十分実用になる --- 技術用語やポート番号は本文中でも英数字のまま
出現することが多いため(HUGINN_CONCEPT.md 16章)。
"""

import glob
import math
import os
import re
from dataclasses import dataclass

import config

_KEYWORD_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{2,}")
_COMMON_TERM_FILE_RATIO = 0.3


@dataclass
class RetrievedDoc:
    path: str
    corpus: str
    score: float
    snippet: str


def extract_keywords(text: str) -> list[str]:
    """英数字の連続(3文字以上)をキーワード候補として抽出する。"""
    return list({m.group(0).lower() for m in _KEYWORD_PATTERN.finditer(text)})


def _corpus_files(corpus: dict) -> list[str]:
    pattern = os.path.join(corpus["root"], corpus["glob"])
    return sorted(glob.glob(pattern, recursive=True))


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return ""


def _document_frequencies(texts: dict, keywords: list[str]) -> dict:
    """keywordごとに、それを含むファイル数(document frequency)を数える。"""
    return {kw: sum(1 for text in texts.values() if kw in text) for kw in keywords}


def _snippet(text: str, keywords: list[str]) -> str:
    lower = text.lower()
    first_hit = min((lower.find(kw) for kw in keywords if kw in lower), default=-1)
    if first_hit == -1:
        return ""
    start = max(0, first_hit - 80)
    end = start + config.RAG_SNIPPET_CHARS
    return text[start:end].replace("\n", " ").strip()


def _search_corpus(corpus: dict, keywords: list[str]) -> list[RetrievedDoc]:
    """1コーパス内でIDF加重スコアリングする。文書頻度はコーパスごとに独立して計算する
    (コーパス間で語の一般性が異なるため。例: "target"はai-security-auditでは大半の
    ファイルに出るが、THMではそうではない)。"""
    files = _corpus_files(corpus)
    if not files:
        return []

    texts = {path: _read(path) for path in files}
    texts = {path: text for path, text in texts.items() if text}
    if not texts:
        return []

    lower_texts = {path: text.lower() for path, text in texts.items()}
    n_docs = len(lower_texts)

    dfs = _document_frequencies(lower_texts, keywords)
    # 大半のファイルに出てくる語("ssh"等)はどのファイルも同じくらい光ってしまい判別に
    # 使えないため、IDFを0にして事実上無視する(§4.4: なぜヒットしたかを追える形を保つ)。
    weights = {}
    for kw, df in dfs.items():
        if df == 0 or df / n_docs > _COMMON_TERM_FILE_RATIO:
            weights[kw] = 0.0
        else:
            weights[kw] = math.log(n_docs / df)

    scored = []
    for path, lower_text in lower_texts.items():
        score = sum(lower_text.count(kw) * weights[kw] for kw in keywords)
        if score <= 0:
            continue
        snippet = _snippet(texts[path], keywords)
        scored.append(RetrievedDoc(path=path, corpus=corpus["name"], score=score, snippet=snippet))

    return scored


def retrieve(query_text: str, top_n: int = None) -> list[RetrievedDoc]:
    """query_textから抽出したキーワードで全コーパスを横断検索し、スコア上位top_n件を返す(読み取り専用)。"""
    top_n = config.RAG_TOP_N if top_n is None else top_n
    keywords = extract_keywords(query_text)
    if not keywords:
        return []

    scored = []
    for corpus in config.RAG_CORPORA:
        corpus_results = _search_corpus(corpus, keywords)
        if not corpus_results:
            continue
        # コーパスごとに文書数・文章密度が違うと素点のまま合算した場合に大きい/冗長な
        # コーパスが常に勝ってしまうため、そのコーパス内の最高得点を1.0とする相対値に
        # 揃えてから横断比較する。
        max_score = max(d.score for d in corpus_results)
        for d in corpus_results:
            d.score = d.score / max_score
        scored.extend(corpus_results)

    scored.sort(key=lambda d: d.score, reverse=True)
    return scored[:top_n]
