import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest


@pytest.fixture(autouse=True)
def isolated_case_db(tmp_path, monkeypatch):
    """テストが実ホームの ~/.local/share/huginn を作らないよう、DB保存先を毎回tmp_pathへ向ける。"""
    import config

    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "huginn-test" / "huginn.db"), raising=False)


_REPO_LOGS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")


def _snapshot_logs():
    if not os.path.isdir(_REPO_LOGS):
        return None
    return {name: (os.path.getsize(os.path.join(_REPO_LOGS, name)), os.path.getmtime(os.path.join(_REPO_LOGS, name)))
            for name in sorted(os.listdir(_REPO_LOGS))}


@pytest.fixture(autouse=True)
def isolated_log_dir(tmp_path, monkeypatch):
    """テストが実際の logs/ へ書かないよう、ログの保存先を毎回tmp_pathへ向ける(独立技術レビュー U1)。"""
    import config

    monkeypatch.setattr(config, "LOG_DIR", str(tmp_path / "huginn-test-logs"))


@pytest.fixture(autouse=True, scope="session")
def real_logs_are_untouched():
    """セッションの前後で、リポジトリの logs/ が変化していないことを確認する(起きなかったことを直接見る)。"""
    before = _snapshot_logs()
    yield
    assert _snapshot_logs() == before, "a test wrote to the real logs/ directory"
