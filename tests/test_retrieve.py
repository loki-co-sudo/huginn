import config
from retrieve import extract_keywords, retrieve


def test_extract_keywords_pulls_ascii_terms_and_lowercases():
    keywords = extract_keywords("python3 (pid=7788) が203.0.113.5:4444へMetasploitらしき接続")
    assert "metasploit" in keywords
    assert "4444" in keywords
    assert "python3" in keywords


def test_extract_keywords_empty_for_japanese_only_text():
    assert extract_keywords("これは日本語だけの文章です") == []


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _single_corpus(tmp_path, name="test-corpus", glob="**/translations/*.md"):
    return [{"name": name, "root": str(tmp_path), "glob": glob}]


def test_retrieve_ranks_discriminating_term_over_common_term(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RAG_CORPORA", _single_corpus(tmp_path))

    # "ssh"は5ファイル中4ファイルに出現(80%)なのでIDFで無視される側、
    # "4444"/"metasploit"は1ファイル(20%)にしか出ないため識別力のある語として残る。
    _write(
        tmp_path / "RoomA/translations/meterpreter.md",
        "Metasploitのmeterpreterはport 4444をよく使う。",
    )
    for i in range(4):
        _write(tmp_path / f"RoomFiller{i}/translations/f.md", "SSHの基礎の話。SSH SSH SSH。")

    results = retrieve("python3が203.0.113.5:4444へMetasploit接続")

    assert results
    assert results[0].path.endswith("meterpreter.md")
    assert results[0].corpus == "test-corpus"
    assert "4444" in results[0].snippet or "Metasploit" in results[0].snippet


def test_retrieve_returns_empty_for_no_keywords(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RAG_CORPORA", _single_corpus(tmp_path))
    _write(tmp_path / "RoomA/translations/x.md", "何か書いてある")

    assert retrieve("日本語だけ") == []


def test_retrieve_skips_unreadable_files_without_crashing(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RAG_CORPORA", _single_corpus(tmp_path))

    bad_path = tmp_path / "RoomA/translations/binary.md"
    bad_path.parent.mkdir(parents=True, exist_ok=True)
    bad_path.write_bytes(b"\xff\xfe\x00\x01not valid utf-8 4444")

    results = retrieve("4444")
    assert results == []


def test_retrieve_searches_multiple_corpora_and_tags_source(tmp_path, monkeypatch):
    corpus_a = tmp_path / "corpus_a"
    corpus_b = tmp_path / "corpus_b"
    monkeypatch.setattr(
        config,
        "RAG_CORPORA",
        [
            {"name": "corpus-a", "root": str(corpus_a), "glob": "**/*.md"},
            {"name": "corpus-b", "root": str(corpus_b), "glob": "**/*.md"},
        ],
    )

    _write(corpus_a / "notes.md", "Metasploitのport 4444についての解説。")
    for i in range(3):
        _write(corpus_a / f"filler{i}.md", "別の話題についての無関係なメモ。")
    _write(corpus_b / "investigation_1.md", "Target scanme.nmap.org, CVE-2018-15473 relevant.")

    results = retrieve("Metasploit 4444")

    assert results
    assert results[0].corpus == "corpus-a"
    assert {d.corpus for d in results} <= {"corpus-a", "corpus-b"}
