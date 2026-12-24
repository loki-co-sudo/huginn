"""検知ツール用の判定(triage_judge)を、固定の架空の項目で測る。

  .venv/bin/python -m evaluation.triage_eval dev        # 指示文の調整に使う問題
  .venv/bin/python -m evaluation.triage_eval holdout    # v2の確認に使った問題
  (field・freshを含む各問題の位置づけはevaluation/README.mdを参照)

expect: quiet=知らせない(benign/needs_investigation)、alert=知らせる(suspicious/malicious)。
"""

import json
import sys
import time
from pathlib import Path

import triage_judge

CASES = Path(__file__).parent / "triage"
ALERT = {"suspicious", "malicious"}
BATCH = 4


def score(cases, verdicts) -> dict:
    alerts = [c for c in cases if c["expect"] == "alert"]
    quiet = [c for c in cases if c["expect"] == "quiet"]
    return {
        "missed": [c["id"] for c in alerts if verdicts.get(c["id"]) not in ALERT],
        "threats": len(alerts),
        "false_alarms": [c["id"] for c in quiet if verdicts.get(c["id"]) in ALERT],
        "undecided": [c["id"] for c in quiet if verdicts.get(c["id"]) not in ALERT | {"benign"}],
        "ordinary": len(quiet),
    }


def main() -> int:
    cases = json.loads((CASES / f"{sys.argv[1]}.json").read_text(encoding="utf-8"))
    # 種類の並びで答えを推測できないよう、脅威と通常の項目を交互に混ぜる。
    half = len(cases) // 2
    mixed = [c for pair in zip(cases[:half], cases[half:]) for c in pair]
    verdicts, started = {}, time.time()
    for i in range(0, len(mixed), BATCH):
        batch = [{"id": c["id"], **c["finding"]} for c in mixed[i:i + BATCH]]
        for j in triage_judge.judge_findings(batch)["judgments"]:
            verdicts[j["id"]] = j["verdict"]
            print(f"{j['id']:20} {j['verdict']:20} {j['confidence']:7} {j['reason']}", flush=True)
    print(json.dumps({**score(cases, verdicts), "seconds": round(time.time() - started)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
