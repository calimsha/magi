"""The artifact query (docs/architecture/worker-tools.md, Artifacts; ADR-0033): what the selection rules left of a bulk
tool output the harness kept whole, read as the output's kind reads it (`ingest/artifacts.py`, `Kind.query`). It reads a
stored file and contacts nothing.

An entry on a host the session's scope check does not hold is dropped before the page is cut, and counted, but for what
a secret scan found in a repository on GitHub. An engagement with no scope check reads none. An entry is shown as the
tool printed it, a found secret included."""
from __future__ import annotations

from magi.engagement import artifacts as AF
from magi.ingest import artifacts as AK
from magi.state import artifacts as SA

from .refusal import ToolRefused
from .registry import Bodies

LISTED = 50                # the artifacts a listing names
PURGED = ("purged: the engagement's evidence was purged and the stored files of its artifacts went with it. What was "
          "selected of them stays in the ledger; run the tool again for the rest")


class ArtifactTools(Bodies):
    def artifact_query(self, artifact: str = "", kind: str = "", host: str = "", q: str = "", page: int = 1) -> str:
        """Read the bulk tool output the harness kept whole (gau and waybackurls URL lists: kind `url-list`), of which
        the ledger holds only what the selection rules took. With no `artifact` and no `kind` it lists the artifacts
        (their hash, kind, size, item count, what they cover); `host` then narrows the list to those covering that name.
        With `artifact` (a hash or its first 8+ digits) or `kind` it returns the entries whose host is `host` (a name,
        which holds the names under it, or a network such as 10.0.0.0/24) and whose text holds `q` (a substring in any
        case, never a pattern), 50 a page: `page` 2 is the next 50. In a pipeline's table (kind `table`: a line of named
        columns), `q` as `<column>=<text>` keeps the lines whose column holds the text: `state=differs`. An entry on a
        host the scope does not hold is dropped and counted, but for a secret found in a repository on GitHub, which is
        shown. Each entry shows its pointer (`line N`), as a record names it. A BloodHound collection (kind
        `bloodhound-zip`) is listed and answers no query: read it with bloodhound_load and bloodhound_query."""
        ctx = self.ctx
        if ctx.scope is None:
            raise ToolRefused("this engagement has no scope check: an artifact is read only for the hosts it holds in scope")
        ctx.live()
        state = ctx.store.state
        if not artifact and not kind:
            return self._listing(host)
        if artifact:
            row = SA.find(state, artifact)
            if row is None:
                raise ToolRefused(f"no artifact {artifact!r} (a hash or its first {SA.PREFIX_MIN}+ digits; "
                                  "artifact_query with no argument lists them)")
            rows = [row]
        else:
            rows = SA.listing(state, kind=kind)
            if not rows:
                raise ToolRefused(f"no artifact of kind {kind!r} (artifact_query with no argument lists them)")
        if page < 1:
            raise ToolRefused("page starts at 1")
        return self._read(rows, host.strip() or None, q or None, (page - 1) * AK.PAGE_SIZE)

    def _listing(self, host: str) -> str:
        rows = SA.listing(self.ctx.store.state, cover=host.strip() or None)
        if not rows:
            return "no artifacts" + (f" cover {host.strip()}" if host.strip() else "")
        lines = [f"- {a['hash'][:16]} {a['kind']} {a['count']} items, {a['size']} bytes, rules v{a['rules']}, covers "
                 f"{', '.join(a['covers'][:8]) or 'nothing in scope'}{'…' if len(a['covers']) > 8 else ''}; "
                 f"{a['source'][:120]}" for a in rows[:LISTED]]
        head = f"{len(rows)} artifact(s)" + (f", {PURGED}" if AF.purged(self.ctx.store.dir) else "")
        return "\n".join([f"{head}:", *lines, *([f"[{len(rows) - LISTED} more]"] if len(rows) > LISTED else [])])

    def _read(self, rows: list[dict], host: str | None, q: str | None, offset: int) -> str:
        scope = self.ctx.scope
        assert scope is not None
        if AF.purged(self.ctx.store.dir):
            return PURGED
        verdicts, readable = dict[str, bool](), scope.reader(self.ctx.store).holds

        def allowed(h: str) -> bool:
            if h not in verdicts:
                verdicts[h] = readable(h)
            return verdicts[h]

        entries: list[tuple[str, AK.Entry]] = []
        more, withheld, skip = False, 0, offset
        for row in rows:
            kind = AK.kinds().get(row["kind"])
            held = AF.open_artifact(self.ctx.store.dir, row["hash"], row["kind"], row.get("name"))
            if kind is None or held is None:
                raise ToolRefused(f"artifact {row['hash'][:12]} ({row['kind']}) cannot be read: its kind is unknown here or "
                                  "its file is not in the engagement directory")
            try:
                got = kind.query(held, AK.Query(allowed, host, q, offset=skip, limit=AK.PAGE_SIZE - len(entries)))
            except AK.QueryError as e:
                raise ToolRefused(str(e)) from None
            withheld += got.withheld
            entries += [(row["hash"][:12], AK.shown(e, chars=kind.chars)) for e in got.entries]
            if got.more:
                more = True
                break
            skip = 0 if got.entries else max(0, skip - got.matched)
        if not entries:
            return "no entry matches" + (f" (withheld: {withheld} on hosts outside the scope)" if withheld else "")
        first = offset + 1
        lines = [f"{first}-{offset + len(entries)}" + (" (more: the next page)" if more else " (the last page)")
                 + (f"; {withheld} entr{'y' if withheld == 1 else 'ies'} on hosts outside the scope withheld" if withheld else "")]
        lines += [f"{h} {e.at}  {e.text}" for h, e in entries]
        return "\n".join(lines)
