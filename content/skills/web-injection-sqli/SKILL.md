---
name: web-injection-sqli
description: "Test SQL, NoSQL and ORM query injection, blind extraction, database-specific exploitation and WAF bypass. OWASP WSTG SQL Injection testing (WSTG-INPV-05 + DBMS sub-pages) — detection + auth-bypass injection, exploitation (UNION, boolean-blind, error-based, out-of-band, time-delay), WAF evasion, stored-procedure + wildcard injection, DBMS-specific surface (Oracle PL/SQL Gateway, MySQL, SQL Server xp_cmdshell/OPENROWSET, PostgreSQL COPY/pg_read_file/PL-Python, MS Access null-byte truncation), NoSQL/MongoDB (operator injection, $ne/$gt auth bypass, $regex blind extraction), ORM injection (Hibernate/Sequelize/Laravel), ORM Leak (Django/Prisma/Ransack), and client-side Web SQL. Use whenever user input reaches a database query."
cwe: [CWE-89, CWE-943]
---

# Web SQLi — SQL & NoSQL Injection Testing

Confirm scope before running anything active — several techniques in the references below are inherently destructive or resource-intensive (stacked-query writes, `OR 1=1` reaching an UPDATE/DELETE elsewhere in the app, file writes, shell functions); call those out explicitly before running them, even in scope.

⚠️ **`OR 1=1` caution, applies throughout this skill**: harmless in the query you're targeting, but apps frequently reuse the same request-derived value across multiple queries — if your condition reaches an UPDATE/DELETE elsewhere, you can cause real, silent data loss.

## Using the references

| Area | Reference |
|---|---|
| A quote or comment changes the answer, a login form, a backend not yet known: detection, auth bypass, fingerprinting | `references/detection-bypass.md` |
| Injection confirmed, data to read: union (one text column too), error, boolean, an error or a `500` as the only difference, time, OOB | `references/exploitation.md` |
| Backend known (MySQL/MSSQL/PostgreSQL/MS Access, Oracle queries and `/pls/`), MongoDB operators (`$ne`) or a value inside `$where`, a field name the client passes to an ORM filter (ORM leak), client-side Web SQL | `references/dbms-specific.md` |
| A sort, limit or column parameter, data stored now and queried later (second-order), "we use prepared statements": `ORDER BY`/`LIMIT`/`INSERT`/`UPDATE`, PDO/emulated-prepare bypass, protocol-level smuggling (version check only), MySQL full-text and `LOAD DATA LOCAL` | `references/injection-positions.md` |
| `SQLITE_ERROR` or `sqlite3.OperationalError` (extraction, bounded time channel, gated `ATTACH` write); MongoDB aggregation pipelines (`$lookup`/`$function`/`$merge`), CouchDB, Elasticsearch, DynamoDB, Cassandra, Couchbase, Neo4j | `references/sqlite-nosql.md` |
| A parameter to confirm or dump by tool: sqlmap batch use, level/risk, tamper/WAF, OS access | `references/sqlmap.md` |

## Tools

sqlmap: full workflow, non-interactive `--batch` usage (`exec`/jobs have no stdin), detection tuning, enumeration/extraction, WAF tampers, and gated OS/file access in `references/sqlmap.md`. Also: fuzzdb SQLi payload lists, MySqloit (MySQL-specific takeover). The manual references cover why a payload works and the cases sqlmap misses.

## Next steps

Confirmed SQLi (especially with `xp_cmdshell`/PL/Python/PL/Perl-level shell access) is usually a Critical finding on its own — chain into `web-authz` if it bypassed login. Note any file-write primitive (MySQL `INTO OUTFILE`, SQL Server `xp_cmdshell`) as a potential path to full host compromise — likely beyond a pure web-app engagement's scope without separate authorization. WSTG overall framework and report structure: `web-methodology`.

- OS command execution confirmed through the database (`xp_cmdshell`, PL/Python, a file write that lands executable code) on a host in scope → `skill_ref('internal-methodology', 'c2-shells')` to hold a shell, then `skill_ref('linux-host-methodology', 'linux-privesc')` or `skill_ref('windows-host-methodology', 'windows-privesc')` for the OS found.
- The input is a structured format (binary, positional, length-prefixed, signed) whose validator accepts only fixed fields → test the regions it does not own (trailing data with the size field adjusted, optional sections, free-form fields) before concluding the query is unreachable: `web-injection-other`, section "Structured inputs that validate".
