"""The check the turn loop tests share: a prompt asks the session for its hand-back."""


def _asks_for_handback(prompt: str) -> bool:
    """The follow-up the loop sends a session that ended its turn without a hand-back names the tool."""
    return "handback" in prompt
