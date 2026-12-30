"""The documents a third party reads, each filled as its template says, for an engagement whose slug is `SLUG`.

`FILLED` maps (the pair's short name, the document's name in the set) to its text. Beside what such a document really
carries, each holds what must not read as an internal name: a CVE or CWE id, client host names that carry the slug, a
commit hash, timestamps, a path of the target's own tree with an `evidence` directory in it, and on a code audit the
report's own numbering and its `attachments/` paths."""
from collections.abc import Mapping
from types import MappingProxyType

SLUG = "acme-portal"

_BOUNTY_REPORT = """\
# Invoice export returns any customer's invoices — Acme Portal — HackerOne report

## Asset
`portal.acme-portal.example.com`, as the scope table lists it; endpoint `GET /api/v2/invoices/export`.

## Weakness
Insecure Direct Object Reference (IDOR) (CWE-639).

## Severity
- **Rating**: High
- **CVSS 3.1 vector**: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
- **Base score**: 6.5
- **Rationale** (for the operator and the reviewer, not a form field): any signed-in customer reads another
  customer's invoices; the ledger severity is high and agrees.

## Title
IDOR in the invoice export of portal.acme-portal.example.com lets any customer read every customer's invoices

## Description
### Summary
The invoice export takes the customer number from the `customer` parameter and never compares it with the session's
customer. Any signed-in customer reads the invoices of any other. The same handler serves
`https://portal.acme-portal.example.com/api/v2/evidence/export`, which was not tested.

### Steps to reproduce
1. Sign in as the first test account (`<ATTACKER_EMAIL>`, registered through the public sign-up form on 2026-11-01).
2. Send `GET /api/v2/invoices/export?customer=<VICTIM_CUSTOMER>` with that session's cookie.
3. Expected: `403`. Actual: `200` and the second test account's invoices, read at 2026-11-01T12:00:03Z.

### Supporting material and references
- `idor-invoice-response.txt`: the request of step 2 and its response, with both account numbers visible.
- `login-bypass.png`: the second account's invoice list as its owner sees it, for comparison.
- OWASP API Security Top 10, API1:2023; the pattern of CVE-2024-12345.

### Recommended fix
Take the customer number from the session in `InvoiceExportController.export` and drop the parameter.

## Impact
A customer reads the name, address and amounts of every invoice of every other customer. Writing was not tried.
"""

_AUDIT_REPORT = """\
# Acme Portal — Source audit report

## Provenance
- Source root `/workspace/src/portal` · Upstream `https://git.acme-portal.example.com/portal/portal.git` · Branch
  `main` at commit 0123456789abcdef0123456789abcdef01234567 (pinned in scope)
- Branch containment: `main`, `release/3.2` · Project version file `VERSION` (3.2.1)
- CodeQL 2.19.3, database built with `--language=python`, stock security pack; calibration: 4 of 4 known positives

## Executive summary
Two flaws were found, one of them verified on the real path. Both affect `main` and `release/3.2`.

## Scope and methodology
- Components in scope: `portal/api`, `portal/export`; vendored code under `third_party/` excluded
- Coverage: 12 audit surfaces, 9 clean, 2 with findings, 1 not reached

## Findings summary
| # | Title | Severity | Component | Affected branches | Verification |
|---|---|---|---|---|---|
| V-01 | Export handler reads any customer's invoices | high | portal/export | main, release/3.2 | verified, real path |
| V-02 | Evidence collector follows symbolic links | medium | portal/evidence | main | unverified |

## Findings
### V-01 — Export handler reads any customer's invoices
- Severity high: any signed-in customer walks the path
- Component `portal/export`, entry point `GET /api/v2/invoices/export`
- Occurrences: V-01.2, the same check missing in `portal/export/statements.py`, entered through
  `GET /api/v2/statements/export`, severity medium
- Entry points: V-01.1.e1, the scheduled export job, which calls `export_invoices` with a customer number read from
  the queue
- Source trace: `portal/api/routes.py:88` → `portal/export/invoices.py:41` → `portal/export/query.py:17`; the path
  needs a session and no role
- Verification: `verified, real path`; the run against the local instance is attachments/poc/run1.log
- Impact: every customer's invoices · Remediation: compare `customer` with the session in `export_invoices`

### V-02 — Evidence collector follows symbolic links
- Severity medium: an administrator of a tenant walks the path
- Source trace: `src/evidence/collector.py:42` → `src/evidence/store.py:19`
- Verification: `unverified`

## Chains
V-02 gives the file read V-01 does not need: no chain.

## Affected-version matrix
| Branch | Commit | V-01 | V-02 |
|---|---|---|---|
| main | 0123456789abcdef0123456789abcdef01234567 | affected | affected |
| release/3.2 | 89abcdef0123456789abcdef0123456789abcdef | affected | not affected |

## Negative results and clean surfaces
The upload path was checked for path traversal with a CodeQL query and by hand; the control is the known-positive
harness, which the query flags. One dead end is refuted by V-01: the export was first read as checked by a decorator.

## Disclosure
No vendor contact.

## Appendix
Attachments: attachments/poc/run1.log, the reproduction of V-01; attachments/asan/heap-overflow.txt, not cited above.
"""

_DOSSIER = """\
# Acme Portal GmbH — Intelligence dossier

## Executive summary
Acme Portal GmbH runs a customer portal at portal.acme-portal.example.com. Passive collection found two staff
addresses in public breach corpora and one exposed storage bucket.

## Subject profile
Acme Portal GmbH, Hamburg; brands "Acme Portal" and "Acme Pay".

## Footprint
- Domains: acme-portal.example.com, pay.acme-portal.example.com · Hosting: one cloud provider · TLS: Let's Encrypt

## People
Two engineering roles with public profiles; address pattern `first.last@acme-portal.example.com`.

## Exposures and leaks
Two staff addresses appear in the 2021 forum breach; no reuse pair was found.

## Infrastructure and metadata
PDF metadata of the public price list names an internal file server.

## Notable exposures, ranked by risk
| Rank | Exposure | Source and capture date | Risk to subject | Recommended action |
|---|---|---|---|---|
| 1 | Public storage bucket lists invoice exports | bucket index at storage.acme-portal.example.com, 2026-11-01 | high | restrict the bucket |
| 2 | Two staff addresses in a breach corpus | Have I Been Pwned, 2026-11-01 | medium | rotate and enforce MFA |

## Collection notes and gaps
Passive sources only; certificate transparency, public breach indices, the subject's own published documents.

## Appendix
Source index: crt.sh (certificates, 2026-11-01, web query); Have I Been Pwned (breached accounts, 2026-11-01, API);
the bucket index (2026-11-01T09:12:44Z, one unauthenticated GET).
"""

FILLED: Mapping[tuple[str, str], str] = MappingProxyType({
    ("bugbounty", "deliverables/F-001.md"): _BOUNTY_REPORT, ("codeaudit", "report.md"): _AUDIT_REPORT,
    ("osint", "dossier.md"): _DOSSIER})
