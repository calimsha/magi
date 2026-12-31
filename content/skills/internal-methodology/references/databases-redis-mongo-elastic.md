# Databases — Redis, MongoDB & Elasticsearch

Unauthenticated-access abuse and RCE for Redis (RDB writes, MODULE LOAD, rogue-master replication), MongoDB keyspace dumping, Elasticsearch index exfil and legacy script RCE.

## Redis

Port 6379, frequently **unauthenticated** (bound to `0.0.0.0` with no
`requirepass`). If `redis-cli -h $TARGET` answers `INFO`, you have full
read/write over the keyspace and its on-disk RDB file.

```bash
redis-cli -h $TARGET INFO                            # version, role, persistence
redis-cli -h $TARGET CONFIG GET dir                  # where an RDB save would land
```

**RCE from an unauth/writable Redis** (all abuse `CONFIG SET dir` +
`dbfilename` to write the RDB to an attacker-chosen path):
- **SSH key** — `dir=/root/.ssh`, `dbfilename=authorized_keys`, `SET x
  "<pubkey>"`, `SAVE`.
- **Webshell** — point `dir` at a web root, save an RDB named `shell.php`/etc.
- **Cron** — write an RDB into `/var/spool/cron/crontabs/root` containing a job.
- **Module load** — `MODULE LOAD` a malicious `.so` (`system.exec`) — the
  cleanest RCE on modern Redis.
- **Rogue-master replication** — `SLAVEOF` an attacker master serving a
  malicious module (redis-rogue-server / RedisModules-ExecuteCommand).

Authenticated but low-priv, or RCE not needed? Loot cached sessions, JWTs, and
credentials straight from the keyspace (`SCAN`; `KEYS *` holds up a busy server). Writable, and an application reads it:
which session, cache or queue key it deserializes → `skill_ref('web-injection-ssrf', 'schemes-escalation')` § A writable
Redis.

## MongoDB

Port 27017. Legacy/default deployments bind to all interfaces with no auth —
connect and read the whole datastore.

```bash
nmap -p27017 --script mongodb-info,mongodb-databases $TARGET
mongosh --host $TARGET                                # operator-provisioned; without it the NSE dump above covers enumeration
> show dbs ; use <db> ; show collections ; db.<coll>.find().limit(20)
```

No auth → dump every collection (credentials, tokens, PII).
If auth is on, brute common creds; older builds also expose the HTTP status
interface on 28017. Post-ex is data theft — MongoDB has no native command
execution.

## Elasticsearch

Port 9200 (REST/JSON), often unauthenticated on internal networks. Read =
full index exfiltration.

```bash
curl $TARGET:9200/                                    # version fingerprint
curl $TARGET:9200/_cat/indices?v                      # list indices + sizes
curl "$TARGET:9200/_all/_search?pretty&size=100"      # dump documents
```

Unauth → exfiltrate all indexed data. Version-gated RCE on legacy builds:
CVE-2015-1427 (Groovy sandbox bypass) and CVE-2014-3120 (MVEL) via a `_search`
`script` field — check the version banner first. A Kibana front end on 5601
(and its own CVEs, e.g. CVE-2019-7609 for RCE) frequently sits alongside.
