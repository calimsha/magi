# Databases — MySQL & PostgreSQL

Client enumeration, default credentials and command execution for MySQL (UDF) and PostgreSQL (`COPY ... PROGRAM`, `pg_execute_server_program`, dblink/FDW, hash extraction). Sibling surfaces: `references/databases-mssql.md`, `references/databases-redis-mongo-elastic.md`, `references/databases-oracle.md`.

## MySQL

Interactive clients (`mysql`, `psql`; `mongosh` for MongoDB is operator-provisioned —
`command -v mongosh`, hand back if absent) prompt and read from the
terminal — run them in a session (`session_open` + `session_send`/`session_read`, `roles/handler.md` "Work the loop, stop at the boundaries").

```bash
mysql -h $TARGET -u root -p                 # try common/default creds first
nmap -p3306 --script mysql-empty-password,mysql-enum $TARGET   # logs in with empty passwords: check the lockout policy first
hydra -L users.txt -P passwords.txt mysql://$TARGET
```

**UDF (User-Defined Function) command execution** — if `FILE` privilege is
available and `secure_file_priv` isn't restrictive, a UDF library
(`lib_mysqludf_sys` or similar) can be written to the plugin directory and
loaded to get `sys_exec()`/`sys_eval()` — direct OS command execution
through the DB service account.

## PostgreSQL

```bash
psql "host=$TARGET user=postgres"                    # try default/trust/no-password first
nmap -p5432 --script pgsql-brute $TARGET             # guesses logins: check the lockout policy first
```

**`COPY ... FROM/TO PROGRAM` command execution** (superuser, PG 9.3+) — the DB
service account gets direct OS command execution:
```sql
COPY (SELECT '') TO PROGRAM 'id > /tmp/o';
DROP TABLE IF EXISTS c; CREATE TABLE c(o text); COPY c FROM PROGRAM 'id'; SELECT * FROM c;
```
**Non-superuser paths** — membership in `pg_read_server_files` /
`pg_write_server_files` / `pg_execute_server_program` grants the same
file/exec primitives without full superuser; the `dblink` and `postgres_fdw`
extensions can be abused for SSRF and internal port scanning; older versions
expose `lo_import`/`lo_export` large-object file R/W. (CVE-2019-9193 —
"`COPY FROM PROGRAM` as RCE" — is **disputed/rejected**: it describes the
documented superuser-gated feature, not a vulnerability. Don't report it as
one; `pg_execute_server_program` membership is the real finding.) Once
superuser, dump `pg_authid`/`pg_shadow`
for the stored password hashes (MD5 or SCRAM-SHA-256) to crack offline.
