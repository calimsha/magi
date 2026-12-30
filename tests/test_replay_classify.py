"""scripts/replay/classify.py prints a replay's changed calls with no engagement text."""
import json

from fixtures.replay_gate import load

cl = load("classify")


def _write(path, verdict, result):
    rec = {"eng": "e", "transcript": "handler-1", "index": 0, "tool": "exec", "verdict": verdict, "result": result,
           "args": {"command": "curl http://客户秘密.example/ -d naïve=Ωmega -H 'X: 🔑' && nc acme-prod 4444"}}
    path.write_text(json.dumps({"meta": {}}) + "\n" + json.dumps(rec) + "\n")


def test_a_changed_call_is_shown_with_no_word_of_its_engagement_in_any_script(tmp_path, capsys):
    _write(tmp_path / "line-old-a.jsonl", "REFUSED", "REFUSED: 客户秘密.example is not in scope (acme-prod)")
    _write(tmp_path / "line-new.jsonl", "ok", "ran")
    cl.changes(tmp_path, "line", [])
    out = capsys.readouterr().out
    assert "lifted: exec" in out and "\u27e6" in out
    for secret in ("客户", "秘密", "example", "naïve", "Ωmega", "🔑", "acme", "prod", "4444"):
        assert secret not in out, secret


def test_refusals_for_a_destination_are_counted_by_the_tier_of_its_position(tmp_path, capsys):
    scopes = [{"tier": "mention", "explicit": False, "mentions_only": True},
              {"tier": "mention", "explicit": True, "mentions_only": False},
              {"tier": "contact", "explicit": False, "mentions_only": False},
              {"tier": "contact", "explicit": False, "mentions_only": False}, None]
    rows = [{"eng": "e", "transcript": "handler-1", "index": n, "tool": "exec", "verdict": "REFUSED",
             "result": "REFUSED: out of scope: h.test is not in scope", **({"scope": s} if s else {})}
            for n, s in enumerate(scopes)]
    path = tmp_path / "line-new.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in ({"meta": {}}, *rows)))
    cl.refusals(path)
    out = capsys.readouterr().out
    assert "refused for a destination, by its position: 4" in out
    assert "     2  undeclared, a token in a contact position" in out
    assert "     1  undeclared, every undeclared token in a mention position" in out
    assert "     1  mention position, excluded, held, random or unread" in out


def test_the_commands_of_a_batch_call_are_read_as_calls_of_their_own(tmp_path):
    rows = [{"eng": "e", "transcript": "handler-1", "index": 0, "part": n, "tool": "exec_batch", "verdict": "ok"}
            for n in (1, 2)]
    path = tmp_path / "line-new.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in ({"meta": {}}, *rows)))
    assert sorted(cl.records(path)) == [("e", "handler-1", 0, 1), ("e", "handler-1", 0, 2)]


def test_a_refusal_keeps_the_tier_of_the_token_its_enforcement_refused():
    """The unknown-host policy may pass a decision's first token and refuse another of it (`allow` refuses a
    link-local mention beside an undeclared contact): the record keeps the tier of the token the refusal names."""
    replay = load("replay")
    noted = {"refusable": [("h.test", "h.test is not in scope", "contact", False),
                           ("169.254.169.254", "169.254.169.254 is not in scope", "mention", False)],
             "mentions_only": False}
    text = "REFUSED: out of scope (unknown destination): 169.254.169.254 is not in scope. Only scope.in targets ..."
    assert replay.refused_scope(noted, text) == {"tier": "mention", "explicit": False, "mentions_only": False}
    assert replay.refused_scope(noted, "REFUSED: h.test is not in scope")["tier"] == "contact"
    assert replay.refused_scope(noted, "REFUSED: the run is over") is None
