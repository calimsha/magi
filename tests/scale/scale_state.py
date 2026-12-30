"""What the scale gate's modules share: the two sizes it compares and the results its summary prints."""
from collections import Counter

SCALES = (1, 4)
RESULTS: dict[str, tuple[Counter, Counter, str]] = {}      # test id -> (counts at 1x, counts at 4x, "ok" | "OVER")
LOWER: list[str] = []      # a pin a run beat: lines the summary prints, never a failure
