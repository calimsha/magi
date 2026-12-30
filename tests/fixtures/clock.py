"""A clock a test gives the code it runs, so that no wait takes time."""
import time


class Clock:
    """Stands in for the module `time`: it stands still until `sleep` moves it on, at once. `time`, a record's
    wall-clock stamp, stays the machine's."""

    time = staticmethod(time.time)

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds
