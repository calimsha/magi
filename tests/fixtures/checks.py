"""A scout under `roe.depth: recon`, whose requests past reading wait for the operator at a `check` gate. The pod is a
shell of this machine (`fixtures.autoingest.Worker`)."""
from pathlib import Path

from fixtures.autoingest import Worker
from fixtures.scope import scope_check

HOST, OTHER = "https://www.acme.test", "https://api.acme.test:8443"
WHY = "the page asks for its list by POST alone, and the list says whether anyone reads it"


class ReconScout:
    """The scout of the wildcard `*.acme.test`, with `dev.acme.test` excluded."""

    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        self.w = w = Worker(tmp_path, monkeypatch, "scout", scope=("domain *.acme.test",), row="*.acme.test", type_="client",
                            mode="supervised")
        w.ctx.scope = scope_check("domain *.acme.test", out=("host dev.acme.test",), rules=w.st)
        w.st.apply({"kind": "setting.set", "key": "roe.depth", "value": "recon"}, actor="operator")

    def settles(self, host: str = "www.acme.test"):
        """Make it the scout of `host`, which the operator picked by a lead. The names of `acme.test` are one host's,
        so the requests to each are pinned to one address."""
        st = self.w.st
        st.apply({"kind": "map.upsert_host", "host": host, "hostnames": ["www.acme.test", "api.acme.test", "third.acme.test"]}, actor="coordinator")
        for ev in ({"kind": "inventory.upsert", "asset": host, "cls": "in", "evidence": "a scope.in entry", "live": True,
                    "resolves_to": ["203.0.113.5"]},
                   {"kind": "lead.add", "scope_item": "*.acme.test", "host": host, "topic": "other", "saw": "a link to /export",
                    "claim": f"the export of {host} answers anyone"}):
            st.apply(ev, actor="operator" if ev["kind"] == "lead.add" else "coordinator")
        lead = st.state["findings"][-1]["id"]
        st.apply({"kind": "lead.pick", "lead": lead}, actor="operator")
        self.w.row = f"{host}#{lead.lower()}"
        scope, self.w = self.w.ctx.scope, self.w.next_scout(f"settler-{lead}")
        self.w.ctx.settles, self.w.ctx.scope = True, scope
        return self

    def writes(self, text: str, at: str) -> str:
        path = self.w.ws / at
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return at

    @property
    def gate(self) -> dict:
        """The one gate open, pending for the operator."""
        [gate] = self.w.st.state["gates"]["open"]
        assert (gate["kind"], gate["status"], gate["handler"]) == ("check", "pending", self.w.row)
        return gate

    def decides(self, status: str) -> None:
        """The operator's `status` on the one pending gate, which ends as if the row's next scout had been told."""
        at = {"scope_item": self.gate["handler"], "next_step": self.gate["next_step"]}
        self.w.st.apply_many([{"kind": "gate.decide", **at, "status": status}, {"kind": "gate.close", **at}], actor="operator")
