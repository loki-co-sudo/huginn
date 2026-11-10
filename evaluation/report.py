"""結果ファイル(run_eval.pyの出力)を並べて比較する。件数と実測値をそのまま出し、率や有意差は主張しない。

    .venv/bin/python -m evaluation.report evaluation/results/A.json evaluation/results/B.json
"""

import json
import statistics
import sys

from evaluation.scoring import OUTCOMES

_SHORT = {"correct": "○", "false_positive": "誤検知", "miss": "見逃し", "wrong": "誤り", "undetermined": "判断不能",
          "harness_error": "基盤エラー"}


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _median(values):
    values = [v for v in values if v is not None]
    return round(statistics.median(values), 1) if values else None


def condition_summary(document: dict) -> dict:
    runs = [run for run in document["runs"] if run.get("summary")]
    records = [record for run in runs for record in run["records"]]
    calls = [call for record in records for call in record.get("calls", [])]
    first_calls = [record["calls"][0] for record in records if record.get("calls")]
    later_calls = [call for record in records for call in record.get("calls", [])[1:]]

    def rate(group):
        tokens = sum(c.get("prompt_tokens") or 0 for c in group)
        seconds = sum(c.get("prompt_eval_sec") or 0 for c in group)
        return round(tokens / seconds, 1) if seconds else None

    per_case = {}
    for record in records:
        entry = per_case.setdefault(record["id"], {"outcomes": [], "wall": [], "prompt_tokens": [], "output_tokens": []})
        entry["outcomes"].append(record["score"]["outcome"])
        entry["wall"].append(record.get("wall_sec"))
        entry["prompt_tokens"].append(sum(c.get("prompt_tokens") or 0 for c in record.get("calls", [])))
        entry["output_tokens"].append(sum(c.get("output_tokens") or 0 for c in record.get("calls", [])))
    return {
        "condition": document["meta"]["condition"],
        "commit": (document["meta"].get("commit") or "")[:7],
        "model": document["meta"].get("model"),
        "runs": len(runs),
        "outcomes_per_run": [run["summary"]["outcomes"] for run in runs],
        "outcomes_total": {name: sum(run["summary"]["outcomes"][name] for run in runs) for name in OUTCOMES},
        "false_positive_on_benign": [run["summary"]["false_positive_on_benign"] for run in runs],
        "miss_on_suspicious": [run["summary"]["miss_on_suspicious"] for run in runs],
        "mechanism_failures": sum(run["summary"]["mechanism_failures"] for run in runs),
        "wall_sec_per_run": [run["summary"]["wall_sec"] for run in runs],
        "prompt_tokens_per_run": [run["summary"]["prompt_tokens"] for run in runs],
        "output_tokens_per_run": [run["summary"]["output_tokens"] for run in runs],
        "prompt_eval_sec_per_run": [run["summary"]["prompt_eval_sec"] for run in runs],
        "eval_sec_per_run": [run["summary"]["eval_sec"] for run in runs],
        "estimate_below_measured": sum(run["summary"]["estimate_below_measured"] for run in runs),
        "prompt_tokens_per_sec_first_call": rate(first_calls),
        "prompt_tokens_per_sec_later_calls": rate(later_calls),
        "model_calls": len(calls),
        "per_case": {case_id: {
            "outcomes": entry["outcomes"],
            "median_wall_sec": _median(entry["wall"]),
            "median_prompt_tokens": _median(entry["prompt_tokens"]),
            "median_output_tokens": _median(entry["output_tokens"]),
        } for case_id, entry in per_case.items()},
    }


def render(documents: list) -> str:
    summaries = [condition_summary(document) for document in documents]
    lines = ["| 条件 | コミット | 回数 | 結果(正/誤検知/見逃し/誤り/判断不能) 各回 | 機構の失敗 | 所要(秒) 各回 | 入力トークン 各回 | 出力トークン 各回 |",
             "|---|---|---|---|---|---|---|---|"]
    for s in summaries:
        outcomes = " ; ".join("/".join(str(o[name]) for name in OUTCOMES[:5]) for o in s["outcomes_per_run"])
        lines.append(
            f"| {s['condition']} | {s['commit']} | {s['runs']} | {outcomes} | {s['mechanism_failures']} | "
            f"{', '.join(str(v) for v in s['wall_sec_per_run'])} | {', '.join(str(v) for v in s['prompt_tokens_per_run'])} | "
            f"{', '.join(str(v) for v in s['output_tokens_per_run'])} |")
    lines += ["", "| 条件 | 入力処理(秒) 各回 | 出力生成(秒) 各回 | 入力処理 トークン/秒(1回目の呼び出し) | 同(2回目以降の呼び出し) | 概算が実測を下回った回数 |",
              "|---|---|---|---|---|---|"]
    for s in summaries:
        lines.append(
            f"| {s['condition']} | {', '.join(str(v) for v in s['prompt_eval_sec_per_run'])} | "
            f"{', '.join(str(v) for v in s['eval_sec_per_run'])} | {s['prompt_tokens_per_sec_first_call']} | "
            f"{s['prompt_tokens_per_sec_later_calls']} | {s['estimate_below_measured']} |")
    case_ids = sorted({case_id for s in summaries for case_id in s["per_case"]})
    lines += ["", "| 問題 | " + " | ".join(s["condition"] for s in summaries) + " |",
              "|---|" + "---|" * len(summaries)]
    for case_id in case_ids:
        cells = []
        for s in summaries:
            entry = s["per_case"].get(case_id)
            if entry is None:
                cells.append("—")
                continue
            marks = " ".join(_SHORT[o] for o in entry["outcomes"])
            cells.append(f"{marks}（中央値 {entry['median_wall_sec']}秒, 入力{entry['median_prompt_tokens']}）")
        lines.append(f"| {case_id} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def review_items(document: dict) -> list:
    """人が確認する項目(当たった・外した照合と、該当した文章)。"""
    items = []
    for run in document["runs"]:
        for record in run["records"]:
            for entry in record["score"]["review"] + record["score"]["mechanism_failures"]:
                items.append({"condition": document["meta"]["condition"], "run": run["run"], "case": record["id"], **entry})
    return items


def main(argv=None) -> int:
    paths = sys.argv[1:] if argv is None else argv
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    documents = [load(path) for path in paths]
    print(render(documents))
    for document in documents:
        for item in review_items(document):
            print(f"- [{item['condition']} 回{item['run']}] {item['case']} {item['kind']}:{item['check']} "
                  f"({item['class']}) {item.get('snippet') or ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
