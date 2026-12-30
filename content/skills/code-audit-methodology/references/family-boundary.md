
# Code Audit Family Boundary — What Belongs to Other Skills

Scope/ROE and severity caveats: see `code-audit-methodology`.

## Family boundary

This corpus is about **finding bugs in source you can read**.

- **Getting** source you were not given — an exposed `.git`, a source map, a leaked
  archive — is recon: `skill_ref('web-recon', 'metafiles-content')`, and
  `skill_ref('web-api', 'recon')` for JS bundle and source-map mining.
- **Exploiting** a sink once the trace is confirmed belongs to the class's own skill:
  `web-injection-sqli`, `web-injection-ssti`, `web-injection-deserialization`,
  `web-injection-ssrf`, `web-xss`, `web-authz`, and the rest of the `web-*` family.
  The language references name the sink and the reachability question; they do not re-teach exploitation.
- **Implants in an AI/ML or MCP server repository or its published artifact**:
  `skill_ref('llm-testing-supply-chain', 'backdoors')` reads the places review misses (helper modules inside
  imported packages, spots beside large data literals, ends of files, shipped files that differ from the tag).
- **Repo secrets, build-hook poisoning and pipeline trust** are
  `skill_ref('cicd-methodology', 'scm-self-hosted-protection')`. This corpus's own
  `references/secrets-history.md` covers only the audit-side sweep and hands off.
- **Public advisories for a pinned product or dependency version** (an n-day exposure of what the tree ships) are `cve-research`: the handler spawns a `cve` helper (`skill="cve-research"`) with the exact product/version and where it was pinned; other roles hand it back. Diffing the fix in source stays `references/patch-diff-version-matrix.md`.
- **Model weights, training data and AI supply chain** are `llm-testing-supply-chain`
  and `llm-testing-model-integrity`. A pickled model file is not a code-audit target.
- **A built mobile app without source** (`.ipa`, `.apk`) is `mobile-methodology`; mobile source you can
  read is `skill_ref('code-audit-languages', 'mobile-native-source')`.
- **Live validation of a source finding** is routed, not performed here: `references/source-to-live-routing.md`.
