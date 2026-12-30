"""Scope events in the ledger: the operator's scope rules, the hosts and addresses of gates, and scope.add and
scope.remove."""

from fixtures.ledger_seed import gate_open, mk, refused, reopened, seed, spawn

from magi.state import EventStore


def test_scope_rules_and_gate_hosts_round_trip(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1", worker_id="worker:w1")
    gate_open(s, "h1", "contact api.other.example (outside the declared scope)", "scope", host="api.other.example",
              actor="worker:w1")
    g = s.state["gates"]["open"][0]
    assert g["kind"] == "scope" and g["host"] == "api.other.example"
    refused(s, {"kind": "scope.rule", "host": "api.other.example", "action": "allow", "actor": "worker:w1"})  # rules are the operator's
    s.apply({"kind": "scope.rule", "host": "API.other.example.", "action": "allow", "note": "program FAQ"})
    s.apply({"kind": "scope.rule", "host": "*.evil.example", "action": "deny"})
    s.apply({"kind": "scope.rule", "host": "api.other.example", "action": "deny"})    # replaces, one row per host
    assert s.state["scope_rules"] == [{"host": "*.evil.example", "action": "deny", "note": ""},
                                      {"host": "api.other.example", "action": "deny", "note": ""}]
    assert s.verify()
    s2 = EventStore(tmp_path)
    assert s2.state["scope_rules"] == s.state["scope_rules"] and s2.state["gates"]["open"][0]["host"] == "api.other.example"
    refused(s, {"kind": "scope.rule_remove", "host": "api.other.example", "actor": "worker:w1"})  # withdrawing a rule is the operator's too
    s.apply({"kind": "scope.rule_remove", "host": "API.other.example."})
    assert s.state["scope_rules"] == [{"host": "*.evil.example", "action": "deny", "note": ""}]
    refused(s, {"kind": "scope.rule_remove", "host": "api.other.example"})                    # no such rule
    s.apply({"kind": "scope.rule_remove", "host": "*.evil.example", "note": "program FAQ changed"})
    assert "scope_rules" not in s.state and s.verify()
    assert "scope_rules" not in EventStore(tmp_path).state
    s.apply({"kind": "scope.rule", "host": "*.evil.example", "action": "allow"})          # a removed host can be ruled again
    rules = [{"host": "*.evil.example", "action": "allow", "note": ""}]
    assert s.state["scope_rules"] == rules and s.verify() and s.replay()[0]["scope_rules"] == rules
    assert reopened(s, tmp_path).state["scope_rules"] == rules


def test_a_gate_records_a_mapped_or_zoned_address_as_the_one_key_of_its_host(tmp_path):
    """A gate's host and address are recorded as `magi.addresses` keys them (IPv4-mapped as IPv4, IPv6 without its
    %zone); an IPv4 text with a %zone and a mapped link-local address are refused."""
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1", worker_id="worker:w1")
    gate_open(s, "h1", "dual-stack peer", "new-host", host="::FFFF:10.13.37.9", actor="worker:w1")
    gate_open(s, "h1", "wifi segment", "new-host", host="::ffff:10.13.37.0/120", actor="worker:w1")
    gate_open(s, "h1", "v6 neighbour", "scope", host="2001:db8::9%eth0", actor="worker:w1")
    gate_open(s, "h1", "portal behind the wifi", "new-host", host="portal.lab.htb", address="::ffff:10.13.37.10",
              actor="worker:w1")
    assert [(g["host"], g.get("address")) for g in s.state["gates"]["open"]] == [
        ("10.13.37.9", None), ("10.13.37.0/24", None), ("2001:db8::9", None), ("portal.lab.htb", "10.13.37.10")]
    ask = {"kind": "gate.open", "scope_item": "h1", "next_step": "another", "actor": "worker:w1"}
    refused(s, {**ask, "gate_kind": "scope", "host": "10.13.37.9%x"}, match="not an IP")
    refused(s, {**ask, "gate_kind": "new-host", "host": "nas.lab.htb", "address": "10.13.37.11%x"}, match="not an IP")
    refused(s, {**ask, "gate_kind": "new-host", "host": "::ffff:169.254.169.254"}, match="link-local")
    refused(s, {**ask, "gate_kind": "new-host", "host": "nas.lab.htb", "address": "::ffff:169.254.169.254"},
            match="the pod itself, its link or no host")
    assert len(s.state["gates"]["open"]) == 4 and s.verify()


def test_scope_events_fold_replay_and_refuse_impossible_changes(tmp_path):
    s = mk(tmp_path, type_="client", mode="supervised")
    add = {"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "App.Example.com", "source": "operator"}
    s.apply(add)
    refused(s, {**add, "value": "app.example.com", "section": "out"}, match="already in scope.in")     # one section per entry
    refused(s, {"kind": "scope.remove", "section": "out", "entry_kind": "host", "value": "app.example.com",
                "source": "operator"}, match="not in scope.out")
    s.apply({"kind": "scope.remove", "section": "in", "entry_kind": "host", "value": "app.example.com", "source": "operator"})
    assert "scope" not in s.state                                     # an empty section reads back as absent
    s.apply({**add, "section": "out", "note": "decommissioned"})
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": "git.example.com/a/b", "commit": "abc",
             "source": "intake"})
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "dev.example.com", "source": "new-host",
             "vhost_of": "app.example.com", "first": True})
    assert [(r["section"], r["value"], r.get("commit"), r.get("vhost_of")) for r in s.state["scope"]] == [
        ("out", "App.Example.com", None, None), ("in", "git.example.com/a/b", "abc", None),
        ("in", "dev.example.com", None, "app.example.com")]
    assert [r.get("first") for r in s.state["scope"]] == [None, None, True]
    assert s.verify() and s.replay()[0]["scope"] == s.state["scope"]
    seed(s, "h1")
    spawn(s, "h1", worker_id="worker:w1")
    refused(s, {**add, "value": "evil.example.com", "actor": "worker:w1"}, match="coordinator-only")
