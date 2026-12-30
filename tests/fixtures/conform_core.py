"""The magi-core container as the web reaches it to run a conform job: by name, through Docker's exec API."""
import shlex
import threading

from fixtures.fake_docker import top_table


class ConformCore:
    """A detached exec is the conform job, which writes to its log and runs until `release`; any other answers at once
    as the job's ack. `execs` gathers the magi command lines, without the shell around the job's."""

    def __init__(self):
        self.id, self.status = "c0ffee000000", "running"
        self.execs: list[list[str]] = []
        self.release = threading.Event()
        self.running: dict[str, str] = {}          # exec id → the log its command appends to, while it runs
        self.answers: dict[str, bytes] = {}        # exec id → the output of an exec run to its end

    def top(self, ps_args=None):
        return top_table([(10 + i, 1, "/usr/local/bin/magi runtime conform") for i, _ in enumerate(self.running)])

    def exec_create(self, container, cmd, **kw):
        assert container == "magi-core"
        if cmd[:2] == ["sh", "-c"]:
            words = shlex.split(cmd[2])
            at = words.index("exec")
            end = words.index(">>", at)
            self.execs.append(words[at + 1:end])
            eid = f"exec{len(self.execs)}"
            self.running[eid] = words[end + 1]
        else:
            self.execs.append(list(cmd))
            eid = f"exec{len(self.execs)}"
            self.answers[eid] = f"{cmd[-1]}: failed conform acknowledged".encode()
        return {"Id": eid}

    def exec_start(self, exec_id, detach=False, **kw):
        if exec_id in self.answers:
            return self.answers[exec_id]
        assert detach
        log = self.running[exec_id]

        def run():
            with open(log, "a") as fh:
                fh.write("opus: open ok\n")
            self.release.wait(10)
            with open(log, "a") as fh:
                fh.write("conform finished: 7 binding(s)\n")
            del self.running[exec_id]
        threading.Thread(target=run, daemon=True).start()

    def exec_inspect(self, exec_id):
        return {"Running": True} if exec_id in self.running else {"Running": False, "ExitCode": 0}
