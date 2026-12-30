# SQLi by Query Position — Second-Order, ORDER BY/LIMIT/INSERT/UPDATE, Prepared-Statement Caveats

Extends `detection-bypass.md` and `exploitation.md`, whose payloads assume the input sits in a `WHERE` value. Use when the classic quote-breakout gives nothing but the parameter still feels query-shaped: sort/limit/column parameters, data stored now and used later, or "prepared statements".

**Write-path caution (applies to every section)**: positions after `INSERT`/`UPDATE`/`DELETE` change data. Scope every condition to rows you own, never use `OR 1=1`-style conditions there, and prefer **non-mutating differentials** (string concatenation, arithmetic, error, timing-bounded). Gate any proof that could modify other users' rows (`skill_ref('web-injection-sqli', 'detection-bypass')` caution applies).

## 1. Second-order SQLi (manual method)

Stored value is escaped when saved and then **re-read and concatenated** into a later query (profile fields, usernames, order notes, filenames, addresses, report names, search history, imported CSV/XML).

1. **Seed** a value containing an inert probe in every stored field you can write, one probe per field, with the field name inside it: `o'f1`, `f2"x`, `f3\`. Record where each is stored.
2. **Trigger every consumer**: profile/preferences pages, password change, "export", admin and moderator views, search, invoices/PDF/email generation, scheduled/reporting jobs, other users' views of your content (own second account), API versions of each. The consumer is often a different endpoint or a delayed job.
3. **Watch** for errors, empty or broken results, 500s, or a changed row count on those consumers; compare against a clean control field.
4. **Non-mutating proof** once a quote reaches SQL: store a value that **concatenates a literal** and see if the *displayed* result merges — for example `a'||'b` (Oracle/PostgreSQL/SQLite), `a' 'b` (MySQL string adjacency), `a'+'b` (SQL Server). A display of `ab` proves the quote closed the string; a display of the literal text proves it did not. A boolean difference then follows the usual rules (`exploitation.md`), kept to your own row.
5. **Danger**: the consumer is frequently an `UPDATE ... WHERE username='<stored>'` (password change, profile save). A destructive-shaped stored value there edits the wrong rows; use only the concatenation or arithmetic differential, never a tautology.
6. **Tooling**: `sqlmap --second-url`/`--second-req` (`sqlmap.md`) automates detection when the response of a *different* URL reflects the effect; seed/trigger remain manual.

## 2. ORDER BY / GROUP BY / HAVING / LIMIT (identifiers and clauses cannot be bound)

Sort and paging parameters (`sort=`, `order=`, `dir=`, `limit=`, `offset=`, `col=`) stay injectable in code that otherwise uses parameters, because identifiers and keywords cannot be bound.

- **Detect**: `sort=1` vs `sort=2` vs `sort=9999` (column-index parse; an error at an out-of-range index also gives the column count), `sort=name` vs `sort=name,x` (error), `sort=name DESC` vs `name+DESC`. A quote does little: the value is rarely quoted, so use expressions, not quote breakouts.
- **Boolean via ordering** (no UNION is possible after `ORDER BY`): `ORDER BY (CASE WHEN (<cond>) THEN col1 ELSE col2 END)`; compare which row ordering returns (choose two columns that sort differently). Generic: `ORDER BY (SELECT CASE WHEN (<cond>) THEN 1 ELSE 2 END)`.
- **Error-based** where ordering is not visible: MySQL `ORDER BY IF(<cond>,1,(SELECT 1 UNION SELECT 2))` (subquery returns more than one row → error), PostgreSQL `ORDER BY (CASE WHEN <cond> THEN 1 ELSE 1/(SELECT 0) END)`, MSSQL `ORDER BY (CASE WHEN <cond> THEN 1 ELSE 1/0 END)`; each errors only when the condition is false.
- **Time-based**: only as a bounded check (≤5 s): MySQL `ORDER BY IF(<cond>,SLEEP(3),1)` (it executes per row — use a one-row query or a small constant), PostgreSQL `pg_sleep` in a `CASE`, MSSQL `;WAITFOR DELAY '0:0:3'` only if stacked.
- **LIMIT/OFFSET**: PostgreSQL accepts subqueries and expressions in `LIMIT`/`OFFSET` (`LIMIT (CASE WHEN <cond> THEN 1 ELSE 0 END)` → row-count boolean); MySQL < 8.0.1 `LIMIT 1 PROCEDURE ANALYSE(EXTRACTVALUE(1,CONCAT(0x3a,(SELECT version()))),1)` error channel (the `PROCEDURE ANALYSE` clause was removed in MySQL 8.0.1); after `LIMIT` MySQL generally cannot take a `UNION`. SQL Server uses `OFFSET ... FETCH` and `TOP`, which accept numeric expressions.
- **`GROUP BY`/`HAVING`**: classic MSSQL column-disclosure errors (`HAVING 1=1` then `GROUP BY <col>` repeatedly: "Column '…' is invalid in the select list because it is not contained in either an aggregate function or the GROUP BY clause") enumerate the select list without UNION.
- **Column/table identifier injection** (`SELECT $col FROM …`): `col=name` valid → `col=(SELECT 1)` works as a subquery in many engines; a boolean subquery in the select list gives a visible difference. Whitelist-bypass: case, quoted identifiers, schema-qualified names.
- **Negative control**: send the same expression with a constant condition both ways (`1=1` vs `1=2`); if both produce identical output the position is not evaluated.

## 3. INSERT / UPDATE values

- **INSERT**: payload closes the value and finishes the tuple: `x'),('y','…`, or **inline subquery as a value**: `x'||(SELECT version())||'` (concatenation operators per DBMS), then **read the stored value back** on the page that shows your own record ("write-back extraction", no output channel needed). Also: column-count mismatches reveal the number of columns by error.
- **UPDATE** (`SET col='…'`, often with `WHERE id=<yours>`): the same inline subquery written into **your own** field; the WHERE stays attached, so extraction stays on your row. Do not use quotes to alter the `WHERE`.
- **Multi-row/batch inserts** (`bulk import`, CSV upload, JSON arrays): one row's payload reaches the same statement as other rows — keep payload to your row.
- **Negative control**: the same text in a bound-parameter field is stored literally.

## 4. Prepared statements: where they stop protecting

Values are bound only **if the driver is in true server-side prepare mode and every fragment is bound**. Check the real mode and the unbindable parts:

1. **Emulated (client-side) prepares**: PHP PDO MySQL defaults to emulation (`PDO::ATTR_EMULATE_PREPARES`); Node `mysql`/`mysql2` `query()` and many ORMs interpolate client-side (`execute()` uses server-side); Go `interpolateParams=true`; PostgreSQL drivers that inline literals. The client-side escaper/parser is then the security boundary.
2. **PDO parser-differential**: PDO runs its **own SQL scanner** to find `?`/`:name` placeholders. In PHP ≤ 8.3 a single MySQL-modelled scanner is used for all drivers (so PostgreSQL backslash handling is wrong: a quoted `\'` construction can fake-out the scanner), and a NUL byte inside a backtick-quoted identifier makes the scanner treat a following `?` as a bound parameter. PHP 8.4 uses per-driver parsers, which narrows but does not remove the class.
   - **Applicability**: PHP PDO with emulated prepares, **and** user input spliced into the SQL text (identifier, `LIKE` fragment or hand-escaped string) while a `?`/`:name` placeholder also exists in the same statement.
   - **Probe (inert)**: send `?%00` (and `?%23%00`) in the spliced fragment. `SQLSTATE[HY093]: Invalid parameter number` appears when the scanner consumed your `?` as a bind marker — the placeholder-count error is the evidence; do not continue to data extraction without approval. `$pdo->quote()` escapes NUL and defends against this particular shape.
3. **Unbindable fragments**: table/column names, `ORDER BY`, `LIMIT` in drivers that cannot bind it, `LIKE` patterns (`%`/`_` remain wildcards even when bound → wildcard injection, see `dbms-specific.md`), `IN (?)` expansions, `SET search_path`, raw fragments in query builders (`whereRaw`, `orderByRaw`, `Sequelize.literal`, `text()`).
4. **Escape-mode mismatches**: PostgreSQL `standard_conforming_strings`, MySQL `NO_BACKSLASH_ESCAPES`, and a connection charset (`SET NAMES gbk`) that disagrees with the escaping function's idea of characters → `skill_ref('web-injection-other', 'unicode-parser-differentials')`.
5. **Second-order**: bound at insert, concatenated at use (section 1).
6. **Stored procedures** that build dynamic SQL (`EXEC('…'+@p)`, `sp_executesql` with concatenated text) are injectable although the call is parameterized.

## 5. Protocol-level query smuggling

Database wire protocols are length-prefixed; a driver that does not bound-check a message length (for example a 32-bit length field overflowed by an enormous parameter) lets bytes of one value be read as *protocol messages*, smuggling extra statements past escaping and binding. It is a **driver-version** issue: confirm the driver/library and version against vendor advisories (`cve-research`, hand back as `component=<driver>@<ver>`). Triggering it black-box needs multi-gigabyte inputs, so **do not attempt it against real targets**; a lab with the vulnerable driver is the only proof route.

## 6. MySQL extras

- **Full-text search**: `MATCH(col) AGAINST ('<input>' IN BOOLEAN MODE)` interprets `+ - > < ( ) ~ * "` — operator injection changes matches (`*` returns everything, `-term` excludes) without SQL syntax. It is a search-logic/filter bypass finding (confirm: `+a -a` returns nothing; `*` returns more), not SQL injection unless the string also leaves the quoted literal.
- **`LOAD DATA LOCAL INFILE` (client side)**: a MySQL *client* that connects to an attacker-chosen server and has `local_infile` enabled will send a local file the server asks for. Relevant to features that take a **database host from the user** (connection tester, import wizards, admin panels) → lab rogue-server proof against your own client; on a real target it is an SSRF-class outbound connection to your listener and needs the SSRF-style approval (`skill_ref('web-injection-ssrf', 'detection-vectors')`).
- **File primitives and privileges**: `FILE` privilege + `secure_file_priv`, see `dbms-specific.md`.

## Completion

For each position: the parameter and clause, the control/test differential pair, the DBMS identified, whether the proof mutated any row (it should not have), and for prepared-statement claims the actual prepare mode (driver config or `HY093`-class evidence) rather than the code comment.
