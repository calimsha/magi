import os
import re

import pytest
from fixtures.content import REPO, SKILLS, real_skills, skill_names, write_skill
from fixtures.ledger_seed import mk

from magi import yamlio
from magi.ingest import ingest
from magi.skills import coverage
from magi.skills.service import COVERING_TERMS, SPREAD_FILES, Open, SkillError, SkillsService
from magi.state import rows as RW

XML = """<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="web01"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
<port protocol="tcp" portid="443"><state state="closed"/></port></ports><os><osmatch name="Linux 5.X"/></os></host>
<host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host></nmaprun>"""


def test_skills_index_load_ref(tmp_path):
    write_skill(tmp_path, "alpha-recon", body="Open references/lookup.md first.",
                refs={"lookup": "Then references/spider.md.", "spider": "# spider"})
    write_skill(tmp_path, "beta-method")
    s = SkillsService(tmp_path)
    assert [(m.name, m.references) for m in s.index()] == [("alpha-recon", ["lookup", "spider"]), ("beta-method", [])]
    body = s.load("alpha-recon")
    assert body.startswith("# skill: alpha-recon\n") and "lookup, spider" in body.splitlines()[1]
    # same-skill links are served in tool form; the raw `references/<name>.md` path never reaches a worker
    assert "Open skill_ref('alpha-recon', 'lookup') first." in body and "references/" not in body
    assert s.ref("alpha-recon", "lookup") == "Then skill_ref('alpha-recon', 'spider')."
    assert s.refs("alpha-recon") == ["lookup", "spider"]
    assert s.index() == s.index() and s.index() is not s.index()          # memoised, copied out
    with pytest.raises(SkillError):
        s.load("../etc")
    with pytest.raises(SkillError):
        s.ref("alpha-recon", "../SKILL")
    with pytest.raises(SkillError):
        s.ref("alpha-recon", "nope")


def test_the_served_corpus_indexes_and_opens_every_skill_and_reference():
    s = real_skills()
    assert sorted(m.name for m in s.index()) == sorted(skill_names())
    for m in s.index():
        assert s.load(m.name).startswith(f"# skill: {m.name}\n")
        for r in m.references:
            assert s.ref(m.name, r), (m.name, r)


def test_skill_search_names_the_matching_section_by_the_call_that_opens_it(tmp_path):
    write_skill(tmp_path, "ad-method", description="Active Directory attacks.",
                body="# Spine\nRoute relay work to references/relay.md.\n## Kerberoast\nRequest TGS tickets.",
                refs={"relay": "# Relay\n## ESC8 web enrollment\nRelay NTLM to the certsrv endpoint with ms-rprn.\n"
                               "```bash\n# ESC8 inside a fence is a shell comment\nntlmrelayx.py -t http://ca\n```\n",
                      "trusts": "# Trusts\nForest trust abuse."})
    write_skill(tmp_path, "web-api", body="# API\nGraphQL introspection.")
    s = SkillsService(tmp_path)

    hits = s.search("esc8 certsrv")
    assert "- skill_ref('ad-method', 'relay') § ESC8 web enrollment\n" in hits and "[certsrv]" in hits
    assert "§ ESC8 inside" not in s.search("esc8")          # a `#` line in a code fence opens no section
    # spine sections answer with skill_load, and same-skill links in a snippet come out in tool form
    assert "- skill_load('ad-method') § Spine" in s.search("relay work")
    assert "skill_ref('ad-method', 'relay')" in s.search("relay work") and "references/" not in s.search("relay work")
    # a punctuated term is one phrase; the frontmatter description is searchable
    assert "§ ESC8 web enrollment" in s.search("ms-rprn") and "skill_load('ad-method')" in s.search("Directory")
    # every term must match; with no such section any term may, and the answer says so
    loose = s.search("graphql kerberoast")
    assert "these match some" in loose and "skill_load('web-api')" in loose and "§ Kerberoast" in loose
    assert "\n- " not in s.search("zzzunknown")
    with pytest.raises(SkillError):
        s.search("  -- ")

    # an edited reference is searchable on the next call
    ref = tmp_path / "ad-method" / "references" / "trusts.md"
    ref.write_text("# Trusts\nSID history injection.")
    os.utime(ref, ns=(ref.stat().st_atime_ns, ref.stat().st_mtime_ns + 1_000_000))
    assert "skill_ref('ad-method', 'trusts')" in s.search("sid history")


def test_skill_search_caps_hits_per_file_and_clamps_the_limit(tmp_path):
    body = "\n".join(f"## Part {i}\ncoerce the target" for i in range(6))
    write_skill(tmp_path, "big-method", refs={"long": body, "other": "# Other\ncoerce once"})
    s = SkillsService(tmp_path)
    out = s.search("coerce", limit=99)
    assert out.count("skill_ref('big-method', 'long')") == 2 and "skill_ref('big-method', 'other')" in out
    assert s.search("coerce", limit=0).count("\n- ") == 1


def test_a_strict_search_needs_every_term_and_leaves_out_a_term_more_files_hold_than_it_keeps(tmp_path):
    """`covering`, `search`'s strict mode: each file once, best first, no fallback to some of the terms, and a term
    whose own match spans more than SPREAD_FILES files left out of the query (alone, it matches nothing)."""
    write_skill(tmp_path, "mid-method", refs={"tomcat": "# Tomcat\n## Manager\napache tomcat manager\n## War\ntomcat war",
                                              "jboss": "# JBoss\njboss console"})
    write_skill(tmp_path, "noise-method", refs={f"n{i}": "# n\nhttp" + (" ssh" if i < SPREAD_FILES else "")
                                                for i in range(SPREAD_FILES + 1)})
    s = SkillsService(tmp_path)
    assert s.covering("tomcat") == [Open("mid-method", "tomcat")]
    assert s.covering("http tomcat") == s.covering("tomcat") and s.covering("http") == []
    assert len(s.covering("ssh")) == SPREAD_FILES
    assert s.covering("tomcat jboss") == [] and "skill_ref('mid-method', 'jboss')" in s.search("tomcat jboss")


def test_a_strict_search_reads_the_first_distinct_terms_of_its_query(tmp_path):
    """`covering` reads its query's first COVERING_TERMS distinct terms: a term past them is not required, and a
    repeated one leaves room for the terms after it."""
    words = [f"word{chr(97 + i)}" for i in range(COVERING_TERMS + 1)]
    write_skill(tmp_path, "mid-method", refs={"words": "# Words\n" + " ".join(words[:COVERING_TERMS]),
                                              "jboss": "# JBoss\njboss console"})
    s = SkillsService(tmp_path)
    assert s.covering(" ".join(words)) == [Open("mid-method", "words")]
    assert s.covering("jboss " * COVERING_TERMS + "tomcat") == []


def test_every_skill_declares_the_weakness_classes_it_tests_as_cwe_ids():
    """Each SKILL.md's frontmatter names `cwe`, a list (empty for a skill of process alone) of distinct `CWE-n` ids
    in numeric order, and the index carries it."""
    bad = {}
    for f in sorted(SKILLS.glob("*/SKILL.md")):
        cwe = yamlio.load(f.read_text().split("---\n", 2)[1]).get("cwe", "missing")
        if not isinstance(cwe, list) or not all(isinstance(c, str) and re.fullmatch(r"CWE-[1-9][0-9]*", c) for c in cwe) \
                or cwe != sorted(set(cwe), key=lambda c: int(c[4:])):
            bad[f.parent.name] = cwe
    assert bad == {}
    assert {m.name: list(m.cwe) for m in real_skills().index()}["web-injection-sqli"] == ["CWE-89", "CWE-943"]


def test_the_committed_coverage_report_is_the_one_the_corpus_renders():
    """docs/skills-coverage.md is generated (`python -m magi.skills.coverage`): a `cwe` edit regenerates it."""
    assert (REPO / "docs" / "skills-coverage.md").read_text() == coverage.render(real_skills().index())


def test_nmap_ingest(tmp_path):
    evs = ingest(XML, "nmap-xml", source="scout")
    assert len(evs) == 1
    ev = evs[0]
    assert ev["host"] == "10.0.0.5" and ev["hostnames"] == ["web01"] and ev["guessed"] == {"os": "Linux 5.X"}
    assert ev["ports"] == ["22/tcp:ssh:OpenSSH:9.2p1", "80/tcp:http:nginx:1.24"]
    with pytest.raises(ValueError):
        ingest("<nope", "nmap-xml")
    with pytest.raises(ValueError):
        ingest(XML, "csv")
    s = mk(tmp_path, mode="supervised", container="", slug="t")
    for ev in evs:
        s.apply(ev)
    h = RW.hosts(s.map)[0]
    assert h["host"] == "10.0.0.5" and [p["port"] for p in h["ports"]] == [22, 80] and h["ports"][0]["product"] == "OpenSSH"
