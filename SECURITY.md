# Security policy

MAGI drives offensive tooling on the operator's behalf, so a flaw in one of its checks can send a command where the
scope did not allow it or show a secret where it should not appear. Reports of such flaws are welcome.

## Reporting a vulnerability

A vulnerability is reported in private through the repository's **Security** tab, with **Report a vulnerability**
(GitHub's private vulnerability reporting). Public issues and pull requests are the wrong place for it until a fix is
out.

A useful report gives the commit it was observed on, the kind of work and the mode, the exact command line or request,
what MAGI did and what it should have done. For a scope question the `scope:` block of `engagement.yaml` and the
command's verdict are enough; engagement data, credentials and client names stay out of the report.

One person maintains MAGI, so no time for an answer is promised. The answer says whether the report is taken as a
vulnerability, and a disclosure date is agreed with the reporter, ninety days after the report at the latest unless both
agree otherwise. Fixes land on `main`, the only supported line, and the reporter is credited in the fix unless they ask not
to be.

## What counts

[docs/security.md](docs/security.md) states what MAGI's security rests on and, under
[What is not promised](docs/security.md#what-is-not-promised) and beside each property, where it stops. A
vulnerability is a case where a property stated there does not hold: a destination the scope check should refuse and
lets through in ordinary work, a gate decided without the operator, a record admitted outside the typed tools, a
secret shown or shipped against the secret gate, or one of the boundaries against an attacker outside the stack
crossed.

A known limit is not a vulnerability. The scope check is a policy check on what a tool call names and not a network
boundary, and a form only a deliberate trick produces is outside what it promises. A report that a limit reaches further
than the document says is still wanted: the document is then wrong and is corrected.

Vulnerabilities in the tools MAGI installs, in Exegol, in pi or in a model provider's service go to their own
maintainers.
