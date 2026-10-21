import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest


@pytest.fixture(autouse=True)
def isolated_case_db(tmp_path, monkeypatch):
    """テストが実ホームの ~/.local/share/huginn を作らないよう、DB保存先を毎回tmp_pathへ向ける。"""
    import config

    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "huginn-test" / "huginn.db"), raising=False)
