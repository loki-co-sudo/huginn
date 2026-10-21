"""R1: run_loopの実行をケースとして保存する記録係(オプトイン)。

run_loopにrecorderを渡したときだけ保存する。保存に失敗しても調査は続け、部分結果を返して「保存されなかった」
ことを`storage`に示す(保存・学習が成功したようには表示しない)。保存する内容はループが取り込み時に
マスクした後のもの(redaction.REDACTION_VERSION)で、モデル由来の文章も保存前にマスクする。
"""

import redaction
from models import Claim, Evidence, evidence_status_for
from storage import StorageError, current_owner

PARSER_VERSION = "tool-result-1"


class CaseRecorder:
    def __init__(self, store, case, model, config_version):
        self.store = store
        self.case = case
        self.model = model
        self.config_version = config_version
        self.run = None
        self.error = None
        self._ids = {}  # ループ内の証拠ID("initial", "tool-1"...) -> 保存した証拠ID

    # 保存の失敗は一度だけ記録し、以降は保存を試みない(調査は止めない)。
    def _guard(self, fn, *args, **kwargs):
        if self.error is not None:
            return None
        try:
            return fn(*args, **kwargs)
        except StorageError as exc:
            self.error = str(exc)
            return None

    def start(self, evidence: dict):
        """実行を開始し、初期観測と入力済みのツール結果を証拠として保存する。"""
        self.run = self._guard(
            self.store.start_run, self.case.id, self.model, self.config_version, current_owner()
        )
        if self.run is None:
            return
        for local_id, content in evidence.items():
            if local_id == "initial":
                source, result = "initial_observation", content
            else:
                source, result = "input_tool_result", content.get("result", content)
            self._store_evidence(local_id, source, result)

    def _store_evidence(self, local_id, source, result, target=None):
        redacted, _ = redaction.redact_tool_result(result)
        if source == "initial_observation":
            # 初期観測はツール結果ではなく(statusキーが無い)、取得できた観測そのもの。
            # ツール結果用の対応表に通すと未知の値として取得失敗(error)に倒れてしまう。
            status, coverage = "ok", {"found": True, "truncated": False, "omitted_count": 0}
        else:
            status, coverage = evidence_status_for(redacted)
        evidence = Evidence.create(
            run_id=self.run.id, source=source, status=status, content=redacted,
            parser_version=PARSER_VERSION, redaction_version=redaction.REDACTION_VERSION,
            coverage=coverage, target=target,
        )
        stored = self._guard(self.store.add_evidence, evidence)
        if stored is not None:
            self._ids[local_id] = stored.id
        return stored

    def begin_action(self, tool, args):
        if self.run is None:
            return None
        action = self._guard(self.store.begin_action, self.run.id, tool, args)
        return action.id if action is not None else None

    def finish_action(self, action_id, local_id, tool, args, result, failed=False):
        """操作の終了と証拠を同じ取引で保存する。"""
        if self.run is None or action_id is None:
            return
        redacted, _ = redaction.redact_tool_result(result)
        status, coverage = evidence_status_for(redacted)
        target = None
        if args.get("expected_start_time") and args.get("expected_boot_id"):
            target = {"pid": args["pid"], "boot_id": args["expected_boot_id"], "start_time": args["expected_start_time"]}
        evidence = Evidence.create(
            run_id=self.run.id, source=tool, status=status, content=redacted,
            parser_version=PARSER_VERSION, redaction_version=redaction.REDACTION_VERSION,
            coverage=coverage, target=target,
        )
        done = self._guard(
            self.store.finish_action, action_id, "failed" if failed else "succeeded", evidence=evidence
        )
        if done is not None:
            self._ids[local_id] = evidence.id

    def abort_action(self, action_id):
        """結果が得られないまま中断された操作。結果不明として残し、成功扱いにしない。"""
        if self.run is not None and action_id is not None:
            self._guard(self.store.finish_action, action_id, "unknown")

    def record_judgment(self, judgment):
        """モデルの仮説を、確認前の主張として保存する(モデルの出力だけで確認済みにしない)。"""
        if self.run is None:
            return
        evidence_ids = [self._ids[i] for i in judgment.get("evaluated_evidence_ids", []) if i in self._ids]
        for hypothesis in judgment.get("hypotheses", []):
            statement = redaction.redact_text(hypothesis.get("statement", ""))
            if not statement:
                continue
            self._guard(self.store.add_claim, Claim.from_model_hypothesis(self.case.id, statement, evidence_ids))

    def finish(self, stop_reason):
        if self.run is None:
            return
        if stop_reason == "interrupted":
            status = "interrupted"
        elif stop_reason in ("error", "context_overflow"):
            status = "error"
        else:
            status = "completed"
        self._guard(self.store.finish_run, self.run.id, status, stop_reason)

    def summary(self):
        saved = self.run is not None and self.error is None
        return {
            "saved": saved,
            "case_id": self.case.id,
            "run_id": self.run.id if self.run is not None else None,
            "error": self.error,
        }
