"""モデルに渡す観測の表現(ビュー)を組み立てる。証拠・検証用の履歴・対象台帳には一切触れない。

- `legacy`: 従来どおり。追加の入力(目的・前回までの発見・記憶)が無ければ、入力をそのまま返す。
- `compact`: 接続を「列名を1回＋行」の表にし、`raw`(ssの生の行)と`start_time`を渡さない。同じ情報は
  解析済みの欄にあり、`start_time`はコントローラーの台帳だけが使う。

鍵の並びは「実行中に変わらない部分 → 増える部分 → 毎回変わる部分」に固定する。Ollamaは直前の要求と
先頭が一致する範囲の処理を再利用するため、ツール結果が末尾に増えるだけなら前半を処理し直さずに済む。

    case / prior_findings (実行中は不変)
    観測の付帯情報・connections (不変。予算超過で末尾を削ったときだけ変わる)
    tool_results (末尾に追加されるだけ)
    memory (照合結果。変わることは少ない)
    reference (毎ステップ変わる)
"""

VIEW_FORMATS = ("legacy", "compact")
CONNECTION_COLUMNS = (
    "proto", "state", "local_addr", "local_port", "peer_addr", "peer_port", "process_name", "pid",
)
_TAIL_KEYS = ("tool_results", "memory", "reference")


def compact_connections(connections: list) -> dict:
    return {
        "columns": list(CONNECTION_COLUMNS),
        "rows": [[connection.get(column) for column in CONNECTION_COLUMNS] for connection in connections],
    }


def render_observation(view: dict, view_format: str = "legacy", context: dict = None, memory: list = None) -> dict:
    """予算に収めた後の観測(view)を、モデルへ送る形にする。入力は変更しない。

    context: {"case": ..., "prior_findings": ...}(任意)。memory: 記憶カードのリスト。Noneなら鍵ごと出さない
    (記憶を使わない実行)。空リストは「照合したが該当なし」。
    """
    if view_format not in VIEW_FORMATS:
        raise ValueError(f"unknown view format {view_format!r}; expected one of {VIEW_FORMATS}")
    if view_format == "legacy" and not context and memory is None:
        return view

    out = {}
    for key, value in (context or {}).items():
        out[key] = value
    for key, value in view.items():
        if key in _TAIL_KEYS:
            continue
        if key == "connections" and view_format == "compact" and isinstance(value, list):
            value = compact_connections(value)
        out[key] = value
    out["tool_results"] = view.get("tool_results", [])
    if memory is not None:
        out["memory"] = memory
    if "reference" in view:
        out["reference"] = view["reference"]
    return out
