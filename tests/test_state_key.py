"""state_key on a worktree whose diff is not UTF-8."""
import os
import subprocess

from circsnug import cli


def _repo(tmp_path):
    def run(*a):
        subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)
    run("init", "-q")
    run("config", "user.email", "t@t")
    run("config", "user.name", "t")
    (tmp_path / "f.c").write_bytes(b"int a;\n")
    run("add", ".")
    run("commit", "-qm", "x")
    return tmp_path


def test_dirty_key_with_binary_diff(tmp_path, monkeypatch):
    d = _repo(tmp_path)
    monkeypatch.setattr(cli, "WORKTREE", str(d))
    sha, clean = cli.state_key(None)
    assert clean == sha[:12]
    (d / "f.c").write_bytes(b"// \xcf\xff\nint a;\n")
    _, k1 = cli.state_key(None)
    assert k1.startswith(sha[:12] + "-d")
    (d / "f.c").write_bytes(b"// \xcf\xfe\nint a;\n")
    _, k2 = cli.state_key(None)
    assert k2 != k1
    assert "�" in cli.git("diff", "HEAD")
