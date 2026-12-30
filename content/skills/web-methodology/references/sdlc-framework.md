# Web Security Testing Framework — SDLC-Integrated Phases

Technique-level testing (the other `web-*` skills) is normally a **Phase 4 (Deployment)** activity in WSTG's SDLC security program:

- **Phase 1 — Before development**: define an SDLC with security built in; establish coding/crypto standards per language/framework in use; define measurement/metrics criteria before development starts.
- **Phase 2 — Definition & design**: review security requirements for ambiguity/gaps (user mgmt, authn, authz, confidentiality, integrity, accountability, session mgmt, transport security, tiered segregation, compliance); review design/architecture docs for centralization opportunities (one auth-decision point beats auth checks scattered across the codebase); build/review UML models against actual designer intent; threat-model against realistic scenarios and confirm each threat is mitigated, accepted, or transferred.
- **Phase 3 — Development**: code walkthroughs (understand structure/flow/intent) followed by code review against checklists (business requirements, OWASP Top 10, the target language/framework's secure-coding guide, applicable regulatory regimes like SOX/HIPAA/PCI). When source is in hand, `code-audit-methodology` is the method for this phase: entry-point inventory, framework modelling, taint triage, and per-language sink catalogues. A static finding is a hypothesis until a PoC runs, and an analyser's zero means nothing until the rule set has been calibrated on known positives.
- **Phase 4 — Deployment**: application penetration testing (where the rest of this skill set operates) + configuration management testing of how the infrastructure itself was deployed/hardened.
- **Phase 5 — Maintenance & operations**: operational management reviews, periodic (monthly/quarterly) health checks, and change verification integrated into the change-management process.

"The same class of bug in five different places" is often a Phase 2 design gap (no centralized control): report it as one root-cause recommendation, not five line-item findings.
