"""The stand-ins of `fixtures.pod` and `fixtures.fake_docker` that run command lines in this host's shell, held to
what the suite's safety relies on."""
import os
import socket

from fixtures.fake_docker import LocalDockerApi
from fixtures.pod import DirPod, local_pod, needs

from magi.exec import service as S


def test_a_dir_pod_runs_a_line_in_its_workspace_with_only_file_tools_and_records_it(tmp_path):
    pod = DirPod(tmp_path)
    line = 'pwd; echo "$HOME"; echo "$PATH"; command -v curl wget nc ssh python3; echo x > /workspace/f'
    r = pod.run(line)
    assert r.stdout.splitlines() == [str(pod.ws), str(pod.ws), str(pod.bin)]
    assert (pod.ws / "f").read_text() == "x\n"
    assert sorted(os.listdir(pod.bin)) == sorted(DirPod.TOOLS)
    assert pod.write_file("/workspace/a/b.txt", "t") == "/workspace/a/b.txt"
    assert (pod.ws / "a" / "b.txt").read_text() == "t"
    assert (pod.ran, pod.written) == ([line], ["/workspace/a/b.txt"])


@needs("tmux")
def test_a_local_pod_keeps_its_tmux_server_shell_and_workspace_under_tmp_path(monkeypatch, tmp_path):
    monkeypatch.setenv("TMUX", "/tmp/tmux-elsewhere/default,1,0")
    monkeypatch.setenv("TMUX_TMPDIR", "/tmp/tmux-elsewhere")
    pod = local_pod(monkeypatch, tmp_path)
    try:
        assert "TMUX" not in os.environ and "TMUX_TMPDIR" not in os.environ and os.environ["SHELL"] == "/bin/sh"
        assert S.JOBS_DIR == str(pod.jobs) and S.SESSION_LOG_DIR == str(pod.transcripts)
        assert all(tmp_path in p.parents for p in (pod.jobs, pod.transcripts))
        code, out, _ = pod.sh('printf "%s|" "$@"; command -v tmux; command -v zsh', args=["a b", "c"])
        assert (code, out) == (0, f"a b|c|{tmp_path / 'bin' / 'tmux'}\n{tmp_path / 'bin' / 'zsh'}\n")
        pod.tmux("new-session", "-d", "-s", "standin", "sleep 30")
        assert pod.tmux("has-session", "-t", "standin", check=False).returncode == 0
        assert (tmp_path / "tmux.sock").is_socket()
    finally:
        pod.close()


def test_local_docker_api_runs_an_exec_with_the_pods_tmp_in_the_tests_directory(tmp_path):
    api = LocalDockerApi(str(tmp_path))
    eid = api.exec_create("c1", ["sh", "-c", "echo hi > /tmp/out; echo done"])["Id"]
    assert api.cmds[eid] == ["sh", "-c", f"echo hi > {tmp_path}/out; echo done"]
    sock: socket.socket = api.exec_start(eid, socket=True)
    stream = b""
    while chunk := sock.recv(4096):
        stream += chunk
    sock.close()
    assert stream == b"\x01\0\0\0" + (5).to_bytes(4, "big") + b"done\n"
    assert api.exec_inspect(eid) == {"ExitCode": 0}
    assert (tmp_path / "out").read_text() == "hi\n"
