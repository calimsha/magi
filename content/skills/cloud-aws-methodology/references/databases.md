
# Cloud AWS Databases — RDS, Redshift, DocumentDB, DynamoDB, ElastiCache

Scope/ROE and severity caveats: see `cloud-aws-methodology`. File-specific:
handle any dump/snapshot/query result as sensitive evidence per the engagement's
data-handling rules. Visible and disruptive: public bucket-policy/ACL changes,
RDS/Redshift snapshot sharing, `--publicly-accessible`, SageMaker
lifecycle/endpoint-config swaps. Read-only first.

## Relational & NoSQL data stores (RDS, Redshift, DocumentDB, DynamoDB)

Common pattern across all four: reach the data via a leaked connection
string/IAM auth token, a public endpoint, or enough control-plane permission
to mint a new credential or a public clone.

### RDS

```bash
aws rds describe-db-instances              # endpoint, username, port, VPC, SG, public?
aws rds describe-db-clusters                # cluster endpoints, IAM roles, IAM auth enabled?
aws rds describe-db-snapshots --include-public --snapshot-type public
aws rds describe-db-cluster-snapshots --include-public --snapshot-type public
```
Public access is off by default; the master password can be attacker-set,
auto-generated, or Secrets-Manager-managed. Encryption is set at creation
time only — an unencrypted DB can be "encrypted" only by snapshotting →
encrypted-copy → restore-as-new-DB.

**Privesc**
| Permission(s) | Abuse |
|---|---|
| `rds:ModifyDBInstance` | Reset the master password directly (needs network reachability to the DB). |
| `rds:AddRoleToDBCluster`/`AddRoleToDBInstance` + `iam:PassRole` | Attach an IAM role to an existing instance/cluster to gain its permissions from inside the DB (e.g. via `aws_s3`/Lambda extensions). |
| `rds:CreateDBInstance` (+`iam:PassRole`) | Add a new instance to an existing cluster (inherits cluster's attached role) or create standalone with a custom instance profile role (name must start `AWSRDSCustom`). |
| `rds:CreateBlueGreenDeployment` + `AddRoleToDBCluster` + `iam:PassRole` + `SwitchoverBlueGreenDeployment` | Clone prod (Blue), attach a high-privilege role to the clone (Green), switch it into production. |

**Aurora role-abuse from inside the DB** (once connected, e.g. after a
password reset): check `pg_extension`/`show variables` for `aws_s3`,
`aws_ml`, `aws_lambda` (Postgres) or `aws_default_s3_role`,
`aurora_load_from_s3_role` (MySQL) — these indicate an attached IAM role
usable for cross-service reads:
```sql
-- Postgres
SELECT aws_commons.create_s3_uri('bucket','file.csv','region') AS s3_uri \gset
SELECT aws_s3.table_import_from_s3('ttemp','','(format text)',:'s3_uri');
```
```sql
-- MySQL
LOAD DATA FROM S3 's3://mybucket/data.txt' INTO TABLE ttemp(col);
```

**Post-exploitation / stealth exfiltration**:
- **Snapshot → public → restore in own account**: `CreateDBSnapshot` +
  `ModifyDBSnapshotAttribute --attribute-name restore --values-to-add all`
  (encrypted snapshots need explicit account IDs, not `all`) + restore.
- **Cross-region automated-backup replication**: `rds:StartDBInstance
  AutomatedBackupsReplication` quietly copies backups to a region defenders
  may not monitor, then `RestoreDBInstanceToPointInTime` + `ModifyDBInstance
  --publicly-accessible` + password reset there.
- **Read replica hijack**: `CreateDBInstanceReadReplica` +
  `ModifyDBInstance` (reset *only the replica's* password, primary
  untouched) — near-undetectable read access while replication continues.
- **Blue/Green clone credential reset**: same idea as the replica trick but
  via `CreateBlueGreenDeployment` + `ModifyDBInstance` on the Green side.
- **RDS Data API bypass**: `rds:ModifyDBCluster --enable-http-endpoint` (or
  `enable-http-endpoint`) + password reset + a Secrets Manager secret lets
  you run SQL over HTTPS via `rds-data execute-statement` with **no VPC
  network path required**.
- **RDS Proxy secret harvest**: `rds:DescribeDBProxies` reveals the
  Secrets Manager ARN backing proxy auth; if `secretsmanager:GetSecretValue`
  is over-permissive, that's direct DB credentials with almost no signal.
- **Full SQL-statement capture via parameter groups**: attach/create a
  custom DB parameter group, flip `general_log`/`log_output` (MySQL,
  immediate) or `log_statement=all` (Postgres, needs reboot), then pull the
  resulting log file via `rds:DownloadDBLogFilePortion` — captures every
  application SQL statement (and any secrets/JWTs embedded in them)
  **without ever needing DB credentials**.
- **Zero-ETL stealth replication to Redshift**: `rds:CreateIntegration`
  against an Aurora PostgreSQL source plus a permissive Redshift resource
  policy authorizing the integration continuously mirrors production data
  into an attacker-controlled Redshift Serverless namespace — no DB creds,
  snapshots, or network exposure needed.
- **`rds:Delete*`/`rds:Modify*`/`rds:Restore*`/`StopDBCluster`/
  `StopDBInstance`** — availability impact (delete/stop instances or
  clusters, alter parameter/subnet groups to weaken security or break
  routing), or data recovery abuse (restore historical states into new,
  attacker-readable instances).
- **`rds:StartExportTask`** — export a snapshot directly to an
  attacker-controlled S3 bucket.

**Persistence**: `rds:ModifyDBInstance --publicly-accessible` (subnet/SG
permitting); create a separate DB-level admin user via SQL (survives a
master-password reset, since it's a distinct credential); share a manual
snapshot publicly for later re-restore.

**Unauthenticated / public exposure**: public snapshots are listable by
anyone (`describe-db-snapshots --include-public`), and a public endpoint
still needs a valid credential or IAM auth token — but combined with a
leaked password it's direct access. URL pattern:
`{name}.{random}.{region}.rds.amazonaws.com:3306/5432`.

### Redshift

```bash
aws redshift describe-clusters | jq -r ".Clusters[].PubliclyAccessible,.MasterUsername,.Endpoint,.IamRoles"
aws redshift get-cluster-credentials --db-user <user> --cluster-identifier <id>
aws redshift get-cluster-credentials-with-iam --cluster-identifier <id>   # inherits caller's IAM perms
psql -h <endpoint> -U admin -d dev -p 5439                                # if publicly accessible
```

**Privesc**: `redshift:DescribeClusters` + `GetClusterCredentials`(-`WithIAM`)
mints login credentials for any cluster you can describe; add
`ModifyCluster` to reset the master password outright.

**Accessing external services from inside Redshift** — a cluster's
attached IAM role(s) (or `default`) are invoked directly from SQL:
```sql
-- Lambda
CREATE EXTERNAL FUNCTION exfunc(INT,INT) RETURNS INT STABLE LAMBDA 'fn' IAM_ROLE default;
-- S3 read/write
COPY table FROM 's3://bucket/prefix' credentials 'aws_iam_role=arn:...' region '<region>';
UNLOAD ('select * from venue') TO 's3://bucket/unload/' iam_role default;
-- DynamoDB
COPY favoritemovies FROM 'dynamodb://ProductCatalog' iam_role 'arn:aws:iam::...:role/MyRedshiftRole';
```
Roles can be chained (comma-separated, first must be able to assume the
second) for further reach.

**Persistence**: `authorize-endpoint-access` / `authorize-snapshot-access`
grant other AWS accounts standing access to the cluster/snapshots.

**Unauthenticated**: URL pattern `{name}.<random>.<region>.redshift.amazonaws.com`.

### DocumentDB

MongoDB-API-compatible, so standard NoSQL injection technique classes
apply directly.

```bash
aws docdb describe-db-clusters       # MasterUsername, Endpoint
aws docdb describe-db-instances      # hostnames
aws docdb describe-db-cluster-snapshots
```
URL pattern: `<name>.cluster-<random>.<region>.docdb.amazonaws.com`. No
dedicated privesc/persistence path beyond generic RDS-family credential/
connection-string exposure — the value is in reaching a valid connection
string or public endpoint.

### DynamoDB

```bash
aws dynamodb list-tables
aws dynamodb describe-table --table-name <t>        # KeySchema = primary/sort key
aws dynamodb describe-continuous-backups --table-name <t>   # PITR enabled?
aws dynamodb list-backups / describe-backup --backup-arn <arn>
```
Default encryption uses an AWS/DynamoDB-owned key (not even your account's
AWS-managed key) unless you specify a CMK.

**Privesc**: `dynamodb:PutResourcePolicy` (resource-based policies) lets you grant yourself or any principal `dynamodb:*` on a
table directly. Pair with `GetResourcePolicy` to
avoid clobbering an existing policy.

**Read/write/exfiltration primitives** — write-only or narrowly-scoped read
grants often still leak full-table data:
- `BatchGetItem`/`GetItem`/`Query`/`PartiQLSelect` — read by known primary
  key (Query only allows `EQ` on the key, limiting blind dumping).
- `Scan` / `PartiQLSelect` on the table (not `WHERE`-scoped) — full-table
  dump in one call.
- **Read-via-write with `UpdateItem` + `ReturnValues=ALL_OLD`** — a
  principal with *only* `UpdateItem` can read an item's full pre-update
  state by performing a harmless attribute update and requesting
  `ALL_OLD`, no RCUs consumed by a real read.
- **Read-via-`TransactWriteItems`** — intentionally fail a
  `ConditionExpression` with `ReturnValuesOnConditionCheckFailure=ALL_OLD`
  set; DynamoDB returns the item's prior attributes in the transaction's
  cancellation reason, again with only write permission.
- **GSI bypass of Scan/Query denial** — with `UpdateTable` (create a GSI,
  `ProjectionType=ALL`, on a low-entropy attribute) + `UpdateItem` (set that
  attribute to a constant on every known key) + `Query` scoped only to the
  new index ARN, you can dump the whole table even when `Scan`/`Query` on
  the base table itself is explicitly denied.
- **Continuous exfil via Kinesis**: `EnableKinesisStreamingDestination`
  forwards every INSERT/MODIFY/REMOVE to an attacker-owned Kinesis stream
  in near real time — no table read permission needed at all.
- **Stealth full-table replication**: `UpdateTable --replica-updates`
  (the replica is a parameter of UpdateTable, not a separate API) on a
  Global Table adds a replica region you control, then `Scan` there.
- **Export/restore paths**: `ExportTableToPointInTime` (needs PITR
  enabled — `UpdateContinuousBackups` turns it on) dumps to an
  attacker-chosen S3 bucket; `CreateTable`+`RestoreTableFromBackup`/
  `RestoreTableToPointInTime`/`RestoreTableFromAwsBackup` clone historical
  state into a new, fully-readable table.
- **`UpdateTimeToLive` mass-deletion**: enable TTL on an attacker-chosen
  attribute, then `UpdateItem` to backdate that attribute on target items
  — triggers automatic deletion (a stealthy, delayed-fuse DoS/evidence-wipe).
- **`PutItem`/`UpdateItem`** — plant XSS/injection payloads consumed
  downstream by an app trusting table contents.
- **`DeleteTable`/`DeleteBackup`** — data loss / recovery-path destruction.

**Injection classes** (when a front-end passes user input into DynamoDB
query construction): standard SQL injection where SQL-syntax access is
exposed; **NoSQL injection** via chained/altered `ComparisonOperator`s
(`NE`, `NOT_CONTAINS`, `GT " "` to match everything) in `Query`/`Scan`
conditions; raw-JSON injection into deprecated `ScanFilter` structures; and
**`:property` injection** where an SDK builds a filter expression string
from user input (`:username = :username or :username` always evaluates
true).

**Persistence**:
- **DynamoDB Streams → Lambda trigger backdoor**: enable a stream on a
  target table, wire it to an attacker-controlled Lambda via
  `create-event-source-mapping` — every subsequent write silently invokes
  attacker code under that Lambda's execution role.
- **DynamoDB as a C2 channel**: use a table as a polling command queue —
  compromised hosts/Lambdas periodically read a `Command` item and execute
  it, reporting results back to the same table.

**Unauthenticated**: no direct unauthenticated path beyond a compromised
credential, cross-account grant, or an app-layer SQL/NoSQL injection point.

## ElastiCache

```bash
aws elasticache describe-cache-clusters              # AuthTokenEnabled (Redis) / connect URL (Memcached)
aws elasticache describe-replication-groups          # reachable Redis endpoints
aws elasticache describe-cache-security-groups        # errors here mean it's using EC2 SGs instead
aws elasticache describe-users / describe-user-groups
aws elasticache describe-snapshots
```
Check `AuthTokenEnabled` on Redis clusters before assuming unauthenticated
access — if disabled and the cluster's security group is reachable, that is
unauthenticated Redis command execution (`CONFIG SET`, `EVAL`/Lua,
module-load-to-RCE; covered by general Redis methodology, not AWS-specific).
No dedicated ElastiCache privesc path is covered here.

## Next steps

- An OpenSearch Service domain and a login whose role sees only some documents → `skill_ref('internal-methodology', 'databases-redis-mongo-elastic')` § OpenSearch: an aggregation that reads past document-level security.
- Sibling surfaces → `references/analytics-ml.md`, `references/storage-data.md`
- Broader cross-service chaining: see `references/storage-data.md`'s Next steps.
