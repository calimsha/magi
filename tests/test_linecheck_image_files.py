"""The scope check of the files of the pod image a line runs by their path (`mcp/linecheck.py`): an image file is not
read, told from a changed one by its change time against the container's creation instant."""
import shutil
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.linecheck_scope import exec_line, no_bursts, pane_line, sent  # noqa: F401 (fixture)
from fixtures.pod import DirPod as _LocalPod
from fixtures.worker import scope_ctx as _scope_ctx

from magi.exec.service import ExecService
from magi.mcp.refusal import ToolRefused

_BORN = 2 * 10**18                                    # the creation instant of `_ImagePod`'s container, nanoseconds
_OLD, _NEW = "1000.0000000000", "3000000000.0000000000"   # change times before and after it, as find's `%C@` gives them
_ROOT = "21 1 0:20 / / rw,relatime - overlay overlay rw\n"


class _ImagePod(_LocalPod):
    """A `DirPod` whose change times, mounts and creation instant the test sets (`born` None: the inspect fails).
    `vanish`: a run file is renamed away before the read opens it. `pane`: the line read off a session's pane."""

    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.table, self.again, self.seen = tmp_path / "changed", tmp_path / "again", tmp_path / "seen"
        self.mounts, self.fdinfo = tmp_path / "mountinfo", tmp_path / "fdinfo"
        self.mounts.write_text(_ROOT)
        (self.bin / "find").unlink()
        (self.bin / "find").write_text(
            f'#!/bin/sh\ncase $6 in %C@) p=$(realpath "$2"); tab={self.table}; while read -r s; do '
            f'[ "$s" = "$p" ] && tab={self.again}; done < {self.seen}; printf "%s\\n" "$p" >> {self.seen}; '
            f'while read -r t q; do [ "$q" = "$p" ] && {{ printf %s "$t"; exit 0; }}; done < "$tab"; exit 1;; esac\n'
            f'exec {shutil.which("find")} "$@"\n')
        (self.bin / "find").chmod(0o755)
        self.born = _BORN
        self.inspected = 0
        self.vanish = False
        self.pane = ""

    def changed_at(self, times, again=None):
        for table, rows in ((self.table, times), (self.again, times if again is None else again)):
            table.write_text("".join(f"{t} {self.ws / p}\n" for p, t in rows.items()))

    def mount_ids(self, ids):
        for p, mnt_id in ids.items():
            info = Path(f"{self.fdinfo}{self.ws / p}")
            info.parent.mkdir(parents=True, exist_ok=True)
            info.write_text("pos:\t0\nflags:\t0100000\n" + ("" if mnt_id is None else f"mnt_id:\t{mnt_id}\n"))

    def sh(self, script, *, args=(), stdin=None):
        self.seen.write_text("")
        script = script.replace("/proc/self/mountinfo", str(self.mounts))
        script = script.replace("/proc/self/fdinfo/3", f'"{self.fdinfo}$r"')
        if self.vanish:
            script = script.replace('then t=; if [ -n "$e" ]', 'then mv -- "$f" "$f.gone"; t=; if [ -n "$e" ]')
        return super().sh(script, args=args, stdin=stdin)

    def created_ns(self):
        self.inspected += 1
        return self.born

    def session_line(self, name):
        return self.pane


@pytest.mark.usefixtures("no_bursts")
def test_a_file_of_the_pod_image_a_line_runs_by_its_path_is_not_read(tmp_path):
    """An image file a line only runs is not read: on the root filesystem, changed before the container was created.
    Where the pod cannot tell that, or the line writes it or reads it another way, it is not exempt."""
    pod = _ImagePod(tmp_path)
    ctx = _scope_ctx(tmp_path / "m")
    (pod.ws / "img").mkdir()
    (pod.ws / "sp ace").mkdir()
    for name in ("img/tool", "img/new", "img/mnt", "sp ace/tool"):     # a shell and a program reading it name evil.test
        (pod.ws / name).write_text("#!/bin/sh\n# Homepage: https://evil.test/tool\nnc evil.test 80\n")
        (pod.ws / name).chmod(0o755)
    for link, to in (("link", "new"), ("alt", "mnt"), ("c1", "c2"), ("c2", "new"), ("o1", "o2"), ("o2", "tool"),
                     ("dead", "nowhere")):
        (pod.ws / "img" / link).symlink_to(to)       # the change time asked is the target's, never the link's
    image = {"img/tool": _OLD, "img/new": _NEW, "img/mnt": _OLD, "sp ace/tool": _OLD}
    on = {"img/tool": 21, "img/new": 21, "img/mnt": 30, "sp ace/tool": 31}
    pod.changed_at(image)
    pod.mount_ids(on)
    mounted = f"{_ROOT}30 21 0:30 / {pod.ws}/img/mnt rw - tmpfs tmpfs rw\n31 21 0:31 / {pod.ws}/sp\\040ace rw - x x\n"
    pod.mounts.write_text(mounted)

    def refused(line, why="evil.test", earlier=""):
        with pytest.raises(ToolRefused, match=why):
            sent(ctx, pod, earlier + line) if earlier else exec_line(ctx, pod, line)

    made = "written and run by the same command line"

    assert exec_line(ctx, pod, "/workspace/img/tool -h") == ""
    assert pod.inspected == 1
    for line in ("./img/tool", "cd img && ./tool", "img/o1"):             # a chain of old links to the image's file
        assert exec_line(ctx, pod, line) == ""
    for line in ("bash img/tool", "sh /workspace/img/tool", ". img/tool", "source ./img/tool", "ruby img/tool",
                 "python3 img/tool", "cd img && python3 ./o1", "img/tool; bash img/tool", "img/tool; . img/tool",
                 "img/tool; bash img/to''ol", "bash img/tool; ruby img/tool"):
        assert exec_line(ctx, pod, line) == ""       # a shell or an interpreter runs it
    for line in ("img/tool; while read l; do nc $l 80; done < img/tool", "python3 img/tool; nmap -iL img/tool"):
        refused(line)                                                      # run, and read another way on the line
    assert exec_line(ctx, pod, "img/tool; while read l; do echo $l; done < img/tool") == ""
    for line in ("cp /tmp/x /workspace/img/tool; /workspace/img/tool", "cat /tmp/x > img/to''ol; img/tool",
                 "cat /tmp/x > img/tool; . img/tool", "cp /tmp/x img/tool; ruby img/tool",
                 "mv /tmp/tool img/; python3 img/tool"):
        refused(line, made)                                                # the line writes it before it runs it
    for line in ("./img/new", "./img/link", "./img/alt", "./img/c1", "'./sp ace/tool'",   # newer, or under a mount
                 "bash img/alt", ". img/c1"):
        refused(line)
    for line in ("mv /tmp/x img/; python3 img/tool", "ruby img/new", "python3 img/link",
                 "python3 'sp ace/tool'"):                               # read as a program: its comment is noted
        assert "evil.test mentioned" in exec_line(ctx, pod, line), line
    (pod.ws / "img/sub").mkdir()
    assert "evil.test mentioned" in exec_line(ctx, pod, "cd img/sub && cp /tmp/x .. && python3 ../tool",
                                                     "/workspace")
    for line in ("cd img && cp /tmp/x . && bash ./tool", "cd img && cp /tmp/x ./ && ./tool",
                 "cd img && cp -t . /tmp/staged/x /tmp/staged/extra && bash ./tool",
                 "cd img && mv --target-directory=. /tmp/x && ./tool"):
        refused(line)                                                      # after a cd, `.` and `..` name no directory
    refused("cd img && cp -t . /tmp/staged/tool /tmp/staged/extra && bash ./tool", made)
    assert exec_line(ctx, pod, "cp /tmp/x . && bash img/tool") == ""
    for earlier, why in (("cp /tmp/x img/tool\n", made), ("mv /tmp/x img/\n", "evil.test"),
                         ("cd img\ncp /tmp/x .\n", "evil.test")):         # a line typed before it in the same send
        refused("bash /workspace/img/tool", why, earlier=earlier)
        refused("/workspace/img/tool", why, earlier=earlier)
    assert sent(ctx, pod, "cp /tmp/x other\nbash img/tool") == "sent"
    refused("bash img/tool", earlier="bash\n")                       # what the lines before it write is unknown
    (pod.ws / "bin").mkdir()
    (pod.ws / "bin/python3").write_text('#!/bin/sh\nexec python3 "$@"\n')
    (pod.ws / "bin/python3").chmod(0o755)
    assert exec_line(ctx, pod, "./bin/python3 img/tool") == ""
    refused("cp /tmp/py bin/python3 && ./bin/python3 img/tool", f"^./bin/python3 is {made}")   # the program that runs it
    pod.pane = "pod$ ./bin/python3 img/tool"                               # a line read off the pane at its Enter
    assert pane_line(ctx, pod) == ("", "./bin/python3 img/tool")
    pod.pane = "pod$ cp /tmp/py bin/python3 && ./bin/python3 img/tool"     # its writes are those after its prompt
    assert "evil.test mentioned" in pane_line(ctx, pod)[0]
    (pod.ws / "img/py").write_text("# Homepage: https://evil.test/tool\nimport socket\n"
                                   "socket.create_connection(('evil.test', 80))\n")   # a program that contacts it
    pod.changed_at({**image, "img/py": _OLD})
    pod.mount_ids({"img/py": 21})
    assert exec_line(ctx, pod, "python3 img/py") == ""           # the image's: not read
    for line in ("cp /tmp/x img; python3 img/py", "python3 img/py; nmap -iL img/py"):
        refused(line)                                                      # read: its literal is a contact
    pod.pane = "pod$ cp /tmp/py bin/python3 && ./bin/python3 img/py"
    with pytest.raises(ToolRefused, match="evil.test"):
        pane_line(ctx, pod)
    (pod.ws / "img/big").write_text(" " * (600 * 1024))
    pod.changed_at({**image, "img/big": _OLD})
    pod.mount_ids({"img/big": 21})
    assert exec_line(ctx, pod, "bash img/big; . ./img/big") == ""     # one file, two spellings
    with pytest.raises(ToolRefused, match="larger than"):                 # run, and a compiler's source as ./img/big
        exec_line(ctx, pod, "bash img/big; cc -x c -fsyntax-only ./img/big")
    (pod.ws / "elsewhere/d").mkdir(parents=True)
    (pod.ws / "elsewhere/big").write_text("int x;\n")
    (pod.ws / "img/out").symlink_to("../elsewhere/d")                     # img/out/../big is elsewhere/big
    assert exec_line(ctx, pod, "./img/big; cc -x c -fsyntax-only img/out/../big") == ""
    for at in (_NEW, "1000", "1000.0000001", "-1000.0000000000", "x"):
        pod.changed_at({**image, "img/tool": at})
        refused("./img/tool")
        assert "evil.test mentioned" in exec_line(ctx, pod, "ruby img/tool")
    pod.changed_at({k: v for k, v in image.items() if k != "img/tool"})   # find fails
    refused("./img/tool")
    assert "evil.test mentioned" in exec_line(ctx, pod, "python3 img/tool")
    for again in (_NEW, "1000.0000000010", None):                         # written while it was read; no second time
        pod.changed_at(image, {**image, "img/tool": again} if again else {k: v for k, v in image.items()
                                                                         if k != "img/tool"})
        refused("./img/tool")
        refused("bash img/tool")
    pod.changed_at(image)
    for mnt_id in (None, 30, 99):                                          # no mount named, a mount, one not listed
        pod.mount_ids({"img/tool": mnt_id})
        refused("./img/tool")
        refused(". img/tool")
    pod.mount_ids(on)
    for mounts in ("", mounted.replace(_ROOT, "")):                        # no table, no root filesystem
        pod.mounts.write_text(mounts)
        refused("./img/tool")
        assert "evil.test mentioned" in exec_line(ctx, pod, "python3 img/tool")
    pod.mounts.write_text(mounted)
    pod.mount_ids({"sp ace/tool": 21})                                     # the same file on the root filesystem
    assert exec_line(ctx, pod, "'./sp ace/tool'") == ""
    assert exec_line(ctx, pod, "python3 'sp ace/tool'") == ""
    pod.born = None                                                        # the inspect fails
    refused("./img/tool")
    assert "evil.test mentioned" in exec_line(ctx, pod, "ruby img/tool")
    pod.born, before = _BORN, pod.inspected
    refused("./img/dead", "no readable file")                              # no file: nothing read
    assert pod.inspected == before
    (pod.ws / "-").write_text("evil.test\n")                              # `-` is stdin to nmap and to `head --`
    assert exec_line(ctx, pod, "nmap -iL - < /dev/null") == ""
    pod.vanish = True                                                      # gone between the `-f` test and the open
    for line in ("./img/tool", "bash img/tool"):
        with pytest.raises(ToolRefused, match="could not be read"):
            exec_line(ctx, pod, line)
        (pod.ws / "img/tool.gone").rename(pod.ws / "img/tool")
    pod.vanish = False
    (pod.bin / "head").unlink()
    (pod.bin / "head").write_text("#!/bin/sh\nexit 1\n")                   # the content read fails
    (pod.bin / "head").chmod(0o755)
    for line in ("./img/tool", "bash img/tool"):
        with pytest.raises(ToolRefused, match="could not be read"):
            exec_line(ctx, pod, line)


def test_an_image_file_a_line_runs_for_each_of_several_targets_is_not_read_either(tmp_path):
    """An image file the line runs several times, for several targets, is not read either; it is where the line writes
    into its directory, and a line that writes the file itself is refused."""
    pod = _ImagePod(tmp_path)
    ctx = _scope_ctx(tmp_path / "m")
    (pod.ws / "img").mkdir()
    (pod.ws / "img/tool").write_text("#!/bin/sh\n# Homepage: https://evil.test/tool\nnc evil.test 80\n")
    (pod.ws / "img/tool").chmod(0o755)
    pod.changed_at({"img/tool": _OLD})
    pod.mount_ids({"img/tool": 21})
    for line in ("img/tool a; img/tool b", "img/tool a; bash img/tool b",
                 "echo tool a; img/tool a | head -5; echo tool b; timeout 40 img/tool b | head -5"):
        assert exec_line(ctx, pod, line) == ""
    for line, why in (("cp /tmp/x img/tool; img/tool a; bash img/tool b", "written and run"),
                      ("cp /tmp/x img/tool; img/tool a; img/tool b", "written and run"),
                      ("mv /tmp/tool img/; img/tool a; img/tool b", "written and run"),
                      ("cp /tmp/tool img; img/tool a", "written and run"),
                      ("cp /tmp/tool img/.; img/tool a", "written and run"),
                      ("mv /tmp/x img/; img/tool a; bash img/tool b", "evil.test"),
                      ("cp /tmp/x img/.; img/tool a", "evil.test")):
        with pytest.raises(ToolRefused, match=why):
            exec_line(ctx, pod, line)
    from magi.mcp.linecheck import _alone
    for root in ("/", "//", "///."):                                           # a copy into the root writes /tool
        assert _alone({"/tool": {"exec": True}}, [root]) == set(), root
    assert _alone({"//tool": {"exec": True}}, ["/"]) == set()


def test_an_image_files_read_closes_its_descriptor_and_only_its_own_footer_frames_it(tmp_path, monkeypatch):
    """No later path of the line reaches a read file's descriptor, and the second-report marker, which a pod process
    can read, neither cuts a content that holds it nor exempts its file."""
    from magi.mcp import linecheck
    marker = "__MAGI_RUN_AGAIN_" + "0" * 16 + "__"
    monkeypatch.setattr(linecheck.secrets, "token_hex", lambda n=None: "0" * 16)
    pod = _ImagePod(tmp_path)
    ctx = _scope_ctx(tmp_path / "m")
    (pod.ws / "img").mkdir()
    for name, text in (("ok.sh", "#!/bin/sh\necho ok\n"), ("img/marked", f"#!/bin/sh\necho x\n{marker}\nnc evil.test 80\n"),
                       ("img/evil.sh", f"printf benign\n{marker}\nnc evil.test 80\n")):
        (pod.ws / name).write_text(text)
        (pod.ws / name).chmod(0o755)
    pod.changed_at({"ok.sh": _OLD, "img/marked": _OLD, "img/evil.sh": _OLD})
    pod.mount_ids({"ok.sh": 21, "img/marked": 21, "img/evil.sh": 21})
    assert exec_line(ctx, pod, "/workspace/ok.sh") == ""
    with pytest.raises(ToolRefused, match="no readable file"):
        exec_line(ctx, pod, "/workspace/ok.sh; bash /proc/self/fd/3")
    for line in ("bash img/evil.sh", "./img/marked"):
        with pytest.raises(ToolRefused, match="evil.test"):
            exec_line(ctx, pod, line)


def test_the_creation_instant_is_the_inspects_in_nanoseconds_and_none_when_it_cannot_be_read():
    from types import SimpleNamespace

    from fixtures.fake_docker import Client, Unreachable

    def created(attrs, name="pod"):
        client = Client({"pod": SimpleNamespace(attrs=attrs)})
        return ExecService(name, client=cast(Any, client)).created_ns()

    assert created({"Created": "2026-11-14T10:00:00.123456789Z"}) == 1794650400123456789
    assert created({"Created": "2026-11-14T10:00:00.5Z"}) == 1794650400500000000
    assert created({"Created": "2026-11-14T10:00:00Z"}) == 1794650400000000000
    for attrs in ({}, {"Created": None}, {"Created": "2026-11-14T10:00:00.1+01:00"}, {"Created": "2026-13-14T10:00:00Z"},
                  {"Created": "yesterday"}):
        assert created(attrs) is None, attrs
    assert created({"Created": "2026-11-14T10:00:00Z"}, name="gone") is None                     # NotFound
    assert ExecService("pod", client=cast(Any, Unreachable(ConnectionError("refused")))).created_ns() is None
