"""評価問題を実モデル(Ollama)で実行して結果を保存する。

    .venv/bin/python -m evaluation.run_eval --condition baseline --runs 3
    .venv/bin/python -m evaluation.run_eval --condition compact-temp0-memory --cases dev-07-corrected-listener

リポジトリ直下で実行する。実際のlogs/・ケースDB・記憶には触れない(一時ディレクトリを使う)。ツールは実行せず、
問題ファイルの応答を返す。1回の呼び出しが数分かかるため、1問ごとに結果ファイルへ書き足す。
"""

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time

import requests

import config
from evaluation import harness, scoring
from ollama_client import OllamaClient

RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _git(*args) -> str:
    try:
        return subprocess.run(["git", "-C", REPO, *args], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _ollama_facts() -> dict:
    facts = {"version": None, "model_digest": None}
    try:
        facts["version"] = requests.get(f"{config.OLLAMA_URL}/api/version", timeout=5).json().get("version")
        for model in requests.get(f"{config.OLLAMA_URL}/api/tags", timeout=5).json().get("models", []):
            if model.get("name") == config.MODEL:
                facts["model_digest"] = model.get("digest")
    except (requests.RequestException, ValueError):
        pass
    return facts


def build_meta(condition_name: str, cases: list, case_set: str) -> dict:
    return {
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "condition": condition_name,
        "condition_settings": harness.CONDITIONS[condition_name],
        "case_set": case_set,
        "case_ids": [case["id"] for case in cases],
        "cases_sha256": harness.cases_digest(cases),
        # 固定した写し(git archive)から実行するときは、元のコミットIDを環境変数で渡す。
        "commit": os.environ.get("HUGINN_EVAL_COMMIT") or _git("rev-parse", "HEAD"),
        "worktree_dirty": False if os.environ.get("HUGINN_EVAL_COMMIT") else bool(_git("status", "--porcelain")),
        "model": config.MODEL,
        "num_ctx": config.NUM_CTX,
        "ollama": _ollama_facts(),
        "cpu": _cpu_model(),
        "python": platform.python_version(),
    }


def run_suite(cases, condition_name, client_factory, runs=1, on_progress=None, document=None, save=None) -> dict:
    """全問題をruns回実行する。client_factory(log_dir, options)がクライアントを返す。"""
    condition = harness.CONDITIONS[condition_name]
    document = document if document is not None else {"meta": {}, "runs": []}
    for run_index in range(1, runs + 1):
        records = []
        document["runs"].append({"run": run_index, "records": records, "summary": None})
        for case in cases:
            with tempfile.TemporaryDirectory(prefix="huginn-eval-") as workdir:
                client = client_factory(os.path.join(workdir, "logs"), condition["options"])
                record = harness.run_case(case, client, condition, workdir)
            record["score"] = scoring.score_record(case, record, memory_used=condition["memory"])
            records.append(record)
            if on_progress:
                on_progress(run_index, record)
            if save:
                save(document)
        document["runs"][-1]["summary"] = scoring.summarize(records)
        if save:
            save(document)
    return document


def rescore(path: str, case_set: str = "dev") -> dict:
    """保存済みの出力を、現在の問題ファイルの採点項目で採点し直す(モデルは呼ばない)。
    採点項目を直したときに使う。元の出力は変えず、採点し直したことをmetaに残す。"""
    with open(path, encoding="utf-8") as f:
        document = json.load(f)
    cases = {case["id"]: case for case in harness.load_cases(case_set)}
    memory_used = document["meta"]["condition_settings"]["memory"]
    for run in document["runs"]:
        for record in run["records"]:
            record["score"] = scoring.score_record(cases[record["id"]], record, memory_used=memory_used)
        run["summary"] = scoring.summarize(run["records"])
    document["meta"]["rescored_with_cases_sha256"] = harness.cases_digest(
        [cases[i] for i in document["meta"]["case_ids"]])
    return document


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Huginnの評価問題を実モデルで実行する")
    parser.add_argument("--condition", choices=sorted(harness.CONDITIONS), default="baseline")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--set", dest="case_set", default="dev")
    parser.add_argument("--cases", help="実行する問題ID(カンマ区切り)。省略すると全問題")
    parser.add_argument("--out", help="結果ファイル(既定: evaluation/results/<日時>-<条件>.json)")
    parser.add_argument("--rescore", metavar="FILE", help="保存済みの結果を現在の採点項目で採点し直して --out に書く(モデル不要)")
    args = parser.parse_args(argv)

    if args.rescore:
        document = rescore(args.rescore, args.case_set)
        with open(args.out or args.rescore, "w", encoding="utf-8") as f:
            json.dump(document, f, ensure_ascii=False, indent=1)
        for run in document["runs"]:
            print(json.dumps({"run": run["run"], **run["summary"]}, ensure_ascii=False))
        return 0

    only = set(args.cases.split(",")) if args.cases else None
    cases = harness.load_cases(args.case_set, only)
    if not cases:
        print("[eval] 実行する問題がありません", file=sys.stderr)
        return 2
    out = args.out or os.path.join(RESULTS_DIR, f"{time.strftime('%Y%m%dT%H%M%S')}-{args.condition}.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    document = {"meta": build_meta(args.condition, cases, args.case_set), "runs": []}

    def save(doc):
        with open(out + ".tmp", "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)
        os.replace(out + ".tmp", out)

    def progress(run_index, record):
        calls = record.get("calls") or []
        print(f"[eval] run {run_index} {record['id']}: {record['score']['outcome']} "
              f"({record['wall_sec']}s, {len(calls)} call(s))", file=sys.stderr, flush=True)

    run_suite(
        cases, args.condition,
        lambda log_dir, options: OllamaClient(log_dir=log_dir, options=options),
        runs=args.runs, on_progress=progress, document=document, save=save,
    )
    for run in document["runs"]:
        print(json.dumps({"run": run["run"], **run["summary"]}, ensure_ascii=False))
    print(f"[eval] saved {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
