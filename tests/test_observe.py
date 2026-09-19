from unittest.mock import MagicMock, patch

from observe import build_observation, collect_connections, parse_ss_output

FIXTURE_PATH = "fixtures/sample_connections.txt"


def _read_fixture():
    with open(FIXTURE_PATH, encoding="utf-8") as f:
        return f.read()


def test_parse_ss_output_fixture_counts_and_shapes():
    connections = parse_ss_output(_read_fixture())

    assert len(connections) == 7

    listen_ssh = connections[0]
    assert listen_ssh.proto == "tcp"
    assert listen_ssh.state == "LISTEN"
    assert listen_ssh.local_addr == "0.0.0.0"
    assert listen_ssh.local_port == "22"
    assert listen_ssh.peer_addr == "0.0.0.0"
    assert listen_ssh.peer_port == "*"
    assert listen_ssh.process_name == "sshd"
    assert listen_ssh.pid == 612

    estab_reverse_shell = connections[3]
    assert estab_reverse_shell.local_addr == "192.0.2.10"
    assert estab_reverse_shell.local_port == "51890"
    assert estab_reverse_shell.peer_addr == "203.0.113.5"
    assert estab_reverse_shell.peer_port == "4444"
    assert estab_reverse_shell.process_name == "python3"
    assert estab_reverse_shell.pid == 7788

    time_wait = connections[4]
    assert time_wait.state == "TIME-WAIT"
    assert time_wait.process_name is None
    assert time_wait.pid is None

    ipv6 = connections[5]
    assert ipv6.local_addr == "2001:db8::10"
    assert ipv6.local_port == "443"
    assert ipv6.peer_addr == "2001:db8::99"
    assert ipv6.peer_port == "51500"

    iface_suffixed = connections[6]
    assert iface_suffixed.local_addr == "192.0.2.10"
    assert iface_suffixed.local_port == "68"
    assert iface_suffixed.process_name is None


def test_parse_ss_output_skips_malformed_line(capsys):
    text = "garbage\n" + _read_fixture()
    connections = parse_ss_output(text)

    assert len(connections) == 7
    captured = capsys.readouterr()
    assert "malformed" in captured.err


def test_build_observation_filters_state_and_limits_count():
    connections = parse_ss_output(_read_fixture())
    observation = build_observation(connections)

    assert observation["connection_count_total"] == 7
    states = {c["state"] for c in observation["connections"]}
    assert states <= {"ESTAB", "LISTEN"}
    assert "TIME-WAIT" not in states
    assert observation["connection_count_included"] == len(observation["connections"])
    assert observation["capture"]["kind"] == "fixture"
    assert observation["capture"]["boot_id"] is None
    assert "start_time" not in observation["connections"][0]


def test_live_observation_attaches_pid_start_time_and_boot_id(monkeypatch):
    connections = parse_ss_output(_read_fixture())
    monkeypatch.setattr("observe.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("observe.read_start_time", lambda pid: {612: "6120", 7788: "77880"}.get(pid))

    observation = build_observation(connections, live=True)

    assert observation["capture"] == {"kind": "live_local", "boot_id": "test-boot"}
    assert observation["connections"][0]["start_time"] == "6120"
    assert observation["connections"][3]["start_time"] == "77880"


def test_collect_connections_invokes_ss_without_shell():
    fake_result = MagicMock(stdout=_read_fixture())
    with patch("observe.subprocess.run", return_value=fake_result) as mock_run:
        connections = collect_connections()

    args, kwargs = mock_run.call_args
    assert args[0] == ["ss", "-tunapH"]
    assert kwargs.get("timeout") == 10
    assert "shell" not in kwargs
    assert len(connections) == 7
