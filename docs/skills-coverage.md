# Declared skill coverage

Generated from the `cwe` list of each `content/skills/*/SKILL.md`; do not edit. Regenerate with
`uv run python -m magi.skills.coverage > docs/skills-coverage.md`.

A row lists the skills that *declare* a class. Nothing checks a skill's text against its declaration, so a
class a skill tests without declaring it reads as missing here: **none declared** is a lead to audit, not
proof of a gap.

64 skills declare 105 weakness classes. 25 of the 2025 CWE Top 25 are declared by a skill.

## CWE Top 25 (2025)

| Rank | CWE | Weakness | Skills |
|---:|---|---|---|
| 1 | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | Cross-site Scripting | `code-audit-languages`, `llm-testing-agents`, `web-client-side`, `web-xss` |
| 2 | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | SQL Injection | `code-audit-languages`, `llm-testing-agents`, `web-injection-sqli` |
| 3 | [CWE-352](https://cwe.mitre.org/data/definitions/352.html) | Cross-Site Request Forgery | `code-audit-methodology`, `llm-testing-mcp`, `thick-client-methodology`, `web-api`, `web-authz`, `web-session` |
| 4 | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | Missing Authorization | `code-audit-methodology`, `llm-testing-mcp`, `web-api`, `web-authz`, `web-identity` |
| 5 | [CWE-787](https://cwe.mitre.org/data/definitions/787.html) | Out-of-bounds Write | `binary-methodology`, `code-audit-languages` |
| 6 | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | Path Traversal | `code-audit-languages`, `code-audit-methodology`, `internal-methodology`, `llm-testing-model-attacks`, `llm-testing-supply-chain`, `web-authz`, `web-client-side`, `web-config` |
| 7 | [CWE-416](https://cwe.mitre.org/data/definitions/416.html) | Use After Free | `binary-methodology`, `code-audit-languages` |
| 8 | [CWE-125](https://cwe.mitre.org/data/definitions/125.html) | Out-of-bounds Read | `binary-methodology` |
| 9 | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | OS Command Injection | `code-audit-languages`, `code-audit-methodology`, `llm-testing-mcp`, `web-injection-other` |
| 10 | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | Code Injection | `cicd-methodology`, `code-audit-languages`, `external-methodology`, `llm-testing-model-attacks`, `web-injection-other` |
| 11 | [CWE-120](https://cwe.mitre.org/data/definitions/120.html) | Classic Buffer Overflow | `binary-methodology` |
| 12 | [CWE-434](https://cwe.mitre.org/data/definitions/434.html) | Unrestricted Upload of File with Dangerous Type | `code-audit-languages`, `code-audit-methodology`, `web-business-logic` |
| 13 | [CWE-476](https://cwe.mitre.org/data/definitions/476.html) | NULL Pointer Dereference | `code-audit-languages` |
| 14 | [CWE-121](https://cwe.mitre.org/data/definitions/121.html) | Stack-based Buffer Overflow | `binary-methodology` |
| 15 | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | Deserialization of Untrusted Data | `code-audit-languages`, `code-audit-methodology`, `internal-methodology`, `llm-testing-agent-skills`, `llm-testing-model-attacks`, `llm-testing-supply-chain`, `web-injection-deserialization` |
| 16 | [CWE-122](https://cwe.mitre.org/data/definitions/122.html) | Heap-based Buffer Overflow | `binary-methodology` |
| 17 | [CWE-863](https://cwe.mitre.org/data/definitions/863.html) | Incorrect Authorization | `cicd-methodology`, `cloud-azure-methodology`, `code-audit-methodology`, `llm-testing-agents`, `llm-testing-mcp`, `llm-testing-rag`, `macos-methodology`, `web-authz` |
| 18 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Improper Input Validation | `code-audit-methodology` |
| 19 | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) | Improper Access Control | `adcs-methodology`, `cloud-aws-methodology`, `cloud-azure-methodology`, `cloud-gcp-methodology`, `containers-methodology`, `enterprise-applications-methodology`, `external-methodology`, `kubernetes-methodology`, `macos-methodology`, `web3-methodology` |
| 20 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Exposure of Sensitive Information to an Unauthorized Actor | `cloud-aws-methodology`, `cloud-azure-methodology`, `cloud-gcp-methodology`, `external-methodology`, `llm-testing-agents`, `llm-testing-mcp`, `llm-testing-model-integrity`, `llm-testing-rag`, `llm-testing-recon`, `web-api`, `web-config`, `web-recon` |
| 21 | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) | Missing Authentication for Critical Function | `cloud-aws-methodology`, `cloud-gcp-methodology`, `code-audit-languages`, `containers-methodology`, `enterprise-applications-methodology`, `external-methodology`, `hardware-methodology`, `internal-methodology`, `kubernetes-methodology`, `llm-testing-model-attacks`, `llm-testing-rag`, `llm-testing-recon`, `network-infrastructure-methodology`, `ot-ics-methodology`, `sccm-methodology`, `wireless-methodology` |
| 22 | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | Server-Side Request Forgery | `cloud-aws-methodology`, `cloud-methodology`, `code-audit-languages`, `code-audit-methodology`, `llm-testing-mcp`, `llm-testing-model-attacks`, `web-authz`, `web-injection-ssrf` |
| 23 | [CWE-77](https://cwe.mitre.org/data/definitions/77.html) | Command Injection | `llm-testing-agents`, `web-injection-other` |
| 24 | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | Authorization Bypass Through User-Controlled Key | `code-audit-languages`, `llm-testing-agents`, `llm-testing-mcp`, `web-api`, `web-authz` |
| 25 | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) | Allocation of Resources Without Limits or Throttling | `code-audit-languages`, `code-audit-methodology`, `llm-testing-model-attacks`, `web-api`, `web-business-logic` |

## Other declared classes

| CWE | Skills |
|---|---|
| [CWE-59](https://cwe.mitre.org/data/definitions/59.html) | `linux-host-methodology`, `windows-host-methodology` |
| [CWE-88](https://cwe.mitre.org/data/definitions/88.html) | `web-injection-other` |
| [CWE-90](https://cwe.mitre.org/data/definitions/90.html) | `web-injection-other` |
| [CWE-91](https://cwe.mitre.org/data/definitions/91.html) | `web-injection-xml` |
| [CWE-93](https://cwe.mitre.org/data/definitions/93.html) | `web-injection-http`, `web-injection-other` |
| [CWE-97](https://cwe.mitre.org/data/definitions/97.html) | `web-injection-other` |
| [CWE-98](https://cwe.mitre.org/data/definitions/98.html) | `web-authz`, `web-injection-other` |
| [CWE-113](https://cwe.mitre.org/data/definitions/113.html) | `web-injection-http` |
| [CWE-134](https://cwe.mitre.org/data/definitions/134.html) | `binary-methodology`, `code-audit-languages`, `web-injection-other` |
| [CWE-190](https://cwe.mitre.org/data/definitions/190.html) | `code-audit-languages`, `web3-methodology` |
| [CWE-203](https://cwe.mitre.org/data/definitions/203.html) | `web-crypto`, `web-error-handling` |
| [CWE-204](https://cwe.mitre.org/data/definitions/204.html) | `web-identity` |
| [CWE-209](https://cwe.mitre.org/data/definitions/209.html) | `web-error-handling` |
| [CWE-235](https://cwe.mitre.org/data/definitions/235.html) | `web-injection-other` |
| [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | `containers-methodology`, `kubernetes-methodology` |
| [CWE-261](https://cwe.mitre.org/data/definitions/261.html) | `network-infrastructure-methodology` |
| [CWE-269](https://cwe.mitre.org/data/definitions/269.html) | `ad-methodology`, `adcs-methodology`, `cloud-aws-methodology`, `cloud-azure-methodology`, `cloud-gcp-methodology`, `cloud-methodology`, `containers-methodology`, `internal-methodology`, `kubernetes-methodology`, `linux-host-methodology`, `macos-methodology`, `sccm-methodology`, `thick-client-methodology`, `web-identity`, `windows-host-methodology` |
| [CWE-287](https://cwe.mitre.org/data/definitions/287.html) | `adcs-methodology`, `cloud-aws-methodology`, `cloud-azure-methodology`, `external-methodology`, `linux-host-methodology`, `ot-ics-methodology`, `web-auth`, `wireless-methodology` |
| [CWE-290](https://cwe.mitre.org/data/definitions/290.html) | `llm-testing-agents`, `llm-testing-model-integrity`, `phishing-methodology` |
| [CWE-294](https://cwe.mitre.org/data/definitions/294.html) | `ad-methodology`, `adcs-methodology`, `hardware-methodology`, `mobile-methodology`, `sccm-methodology`, `web3-methodology`, `wireless-methodology` |
| [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | `llm-testing-mcp`, `mobile-methodology`, `thick-client-methodology`, `wireless-methodology` |
| [CWE-300](https://cwe.mitre.org/data/definitions/300.html) | `wireless-methodology` |
| [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | `web-auth` |
| [CWE-312](https://cwe.mitre.org/data/definitions/312.html) | `hardware-methodology`, `linux-host-methodology`, `mobile-methodology`, `thick-client-methodology` |
| [CWE-319](https://cwe.mitre.org/data/definitions/319.html) | `enterprise-applications-methodology`, `network-infrastructure-methodology`, `ot-ics-methodology`, `web-crypto` |
| [CWE-326](https://cwe.mitre.org/data/definitions/326.html) | `external-methodology`, `web-crypto` |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `code-audit-languages`, `code-audit-methodology`, `mobile-methodology`, `network-infrastructure-methodology`, `web-crypto` |
| [CWE-330](https://cwe.mitre.org/data/definitions/330.html) | `web-session` |
| [CWE-346](https://cwe.mitre.org/data/definitions/346.html) | `web-client-side` |
| [CWE-347](https://cwe.mitre.org/data/definitions/347.html) | `ad-methodology`, `hardware-methodology`, `llm-testing-agent-skills`, `llm-testing-model-integrity`, `mobile-methodology`, `web-api`, `web-authz`, `web-session`, `web3-methodology` |
| [CWE-349](https://cwe.mitre.org/data/definitions/349.html) | `web-injection-http` |
| [CWE-362](https://cwe.mitre.org/data/definitions/362.html) | `code-audit-languages`, `web-business-logic` |
| [CWE-367](https://cwe.mitre.org/data/definitions/367.html) | `llm-testing-agent-skills` |
| [CWE-384](https://cwe.mitre.org/data/definitions/384.html) | `web-session` |
| [CWE-427](https://cwe.mitre.org/data/definitions/427.html) | `cicd-methodology`, `linux-host-methodology`, `llm-testing-supply-chain`, `macos-methodology`, `thick-client-methodology`, `windows-host-methodology` |
| [CWE-428](https://cwe.mitre.org/data/definitions/428.html) | `windows-host-methodology` |
| [CWE-444](https://cwe.mitre.org/data/definitions/444.html) | `web-injection-http` |
| [CWE-451](https://cwe.mitre.org/data/definitions/451.html) | `llm-testing-agent-skills` |
| [CWE-470](https://cwe.mitre.org/data/definitions/470.html) | `web-injection-other` |
| [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | `hardware-methodology` |
| [CWE-506](https://cwe.mitre.org/data/definitions/506.html) | `llm-testing-model-integrity`, `llm-testing-supply-chain` |
| [CWE-521](https://cwe.mitre.org/data/definitions/521.html) | `ad-methodology`, `internal-methodology`, `network-infrastructure-methodology`, `password-auditing-methodology`, `web-auth`, `wireless-methodology` |
| [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | `ad-methodology`, `cicd-methodology`, `cloud-aws-methodology`, `cloud-azure-methodology`, `cloud-gcp-methodology`, `containers-methodology`, `linux-host-methodology`, `macos-methodology`, `sccm-methodology`, `windows-host-methodology` |
| [CWE-524](https://cwe.mitre.org/data/definitions/524.html) | `web-config` |
| [CWE-525](https://cwe.mitre.org/data/definitions/525.html) | `web-auth` |
| [CWE-527](https://cwe.mitre.org/data/definitions/527.html) | `web-recon` |
| [CWE-538](https://cwe.mitre.org/data/definitions/538.html) | `web-config` |
| [CWE-540](https://cwe.mitre.org/data/definitions/540.html) | `web-recon` |
| [CWE-598](https://cwe.mitre.org/data/definitions/598.html) | `web-session` |
| [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | `web-client-side` |
| [CWE-611](https://cwe.mitre.org/data/definitions/611.html) | `code-audit-languages`, `code-audit-methodology`, `sccm-methodology`, `web-injection-xml` |
| [CWE-613](https://cwe.mitre.org/data/definitions/613.html) | `web-session` |
| [CWE-614](https://cwe.mitre.org/data/definitions/614.html) | `web-session` |
| [CWE-640](https://cwe.mitre.org/data/definitions/640.html) | `web-auth` |
| [CWE-643](https://cwe.mitre.org/data/definitions/643.html) | `web-injection-xml` |
| [CWE-693](https://cwe.mitre.org/data/definitions/693.html) | `web-config` |
| [CWE-732](https://cwe.mitre.org/data/definitions/732.html) | `ad-methodology`, `linux-host-methodology`, `macos-methodology`, `windows-host-methodology` |
| [CWE-776](https://cwe.mitre.org/data/definitions/776.html) | `web-injection-xml` |
| [CWE-778](https://cwe.mitre.org/data/definitions/778.html) | `cloud-aws-methodology`, `cloud-gcp-methodology`, `detection-engineering`, `kubernetes-methodology` |
| [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `cicd-methodology`, `hardware-methodology`, `llm-testing-recon`, `mobile-methodology`, `thick-client-methodology` |
| [CWE-829](https://cwe.mitre.org/data/definitions/829.html) | `cicd-methodology`, `llm-testing-agent-skills`, `llm-testing-supply-chain` |
| [CWE-840](https://cwe.mitre.org/data/definitions/840.html) | `web-business-logic` |
| [CWE-915](https://cwe.mitre.org/data/definitions/915.html) | `code-audit-languages`, `web-api`, `web-injection-other` |
| [CWE-916](https://cwe.mitre.org/data/definitions/916.html) | `password-auditing-methodology`, `web-crypto` |
| [CWE-917](https://cwe.mitre.org/data/definitions/917.html) | `code-audit-languages`, `web-injection-other` |
| [CWE-926](https://cwe.mitre.org/data/definitions/926.html) | `mobile-methodology` |
| [CWE-943](https://cwe.mitre.org/data/definitions/943.html) | `web-injection-sqli` |
| [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html) | `web-session` |
| [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html) | `web-client-side` |
| [CWE-1039](https://cwe.mitre.org/data/definitions/1039.html) | `llm-testing-model-integrity` |
| [CWE-1191](https://cwe.mitre.org/data/definitions/1191.html) | `hardware-methodology` |
| [CWE-1236](https://cwe.mitre.org/data/definitions/1236.html) | `web-injection-other` |
| [CWE-1265](https://cwe.mitre.org/data/definitions/1265.html) | `web3-methodology` |
| [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) | `code-audit-languages`, `web-injection-prototype-pollution` |
| [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) | `code-audit-languages`, `code-audit-methodology`, `web-injection-other` |
| [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html) | `code-audit-languages`, `code-audit-methodology`, `external-methodology`, `llm-testing-supply-chain`, `web-injection-ssti` |
| [CWE-1385](https://cwe.mitre.org/data/definitions/1385.html) | `web-client-side` |
| [CWE-1392](https://cwe.mitre.org/data/definitions/1392.html) | `ad-methodology`, `enterprise-applications-methodology`, `internal-methodology`, `network-infrastructure-methodology`, `web-auth` |
| [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) | `cve-research`, `external-methodology` |
| [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | `cicd-methodology`, `llm-testing-agent-skills`, `llm-testing-agents`, `llm-testing-mcp`, `llm-testing-methodology`, `llm-testing-model-attacks`, `llm-testing-model-integrity`, `llm-testing-rag` |

## Skills that declare no class

- `bugbounty-methodology`
- `forensics-methodology`
- `lab-methodology`
- `osint-methodology`
- `web-methodology`
