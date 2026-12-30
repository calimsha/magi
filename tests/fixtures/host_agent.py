"""Fixtures shared by the host agent's test files (`tests/test_agent*.py`)."""


_SPAWNED: list[list[str]] = []          # commands the host agent would have run (see _NoJob)


class _NoJob:
    """Stands in for agent.Job: records the command instead of running `magi pod …` on this host."""

    def __init__(self, cmd, cwd, stdin=None):
        self.id, self.cmd = "job1", cmd
        _SPAWNED.append(cmd)

    def view(self):
        return {"id": self.id, "cmd": " ".join(self.cmd)}
