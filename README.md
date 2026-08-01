# audit-service

Consumes audit events from Kafka, validates and redacts them, then writes them to two places:

| Sink | Role | On failure |
|---|---|---|
| **Object store** (MinIO / Scality / S3) | **System of record.** Immutable, Object Lock. | Do not commit. Rewind. Retry. |
| **MongoDB** | Search cache. Rebuildable from the archive. | Park on retry topic, commit anyway. |

That asymmetry is the core design rule: a compliance archive must never be blocked because a
convenience index is unavailable.

---

## Run it locally

### 1. Infrastructure

Kafka, MongoDB and MinIO on Docker Desktop. **MinIO must be started with Object Lock support**,
and the bucket must be created with it enabled — Object Lock cannot be added to a bucket
afterwards. The service creates the bucket correctly on first start if it does not exist.

```bash
# topics — 30 partitions, and cleanup.policy MUST be delete, never compact
kafka-topics --bootstrap-server localhost:9092 --create --topic audit.events.v1 \
  --partitions 30 --replication-factor 1 --config cleanup.policy=delete

kafka-topics --bootstrap-server localhost:9092 --create --topic audit.retry.search.v1 \
  --partitions 6 --replication-factor 1 --config cleanup.policy=delete

kafka-topics --bootstrap-server localhost:9092 --create --topic audit.dlq.v1 \
  --partitions 6 --replication-factor 1 --config cleanup.policy=delete
```

> **`cleanup.policy` must be `delete`.** Log compaction keeps only the newest record per key and
> discards the rest — on an audit topic that silently erases the history you are required to keep.

### 2. Start

```bash
mvn spring-boot:run -Dspring-boot.run.profiles=dev
```

Defaults: Kafka `localhost:9092`, MongoDB `localhost:27017/audit`, MinIO `localhost:9000`,
service on `:8088`.

### 3. Smoke test

```bash
curl -X POST "http://localhost:8088/dev/events?count=500"
```

Then check all three stages:

```bash
# archive — objects appear after a flush trigger fires (see below)
mc ls -r local/audit-archive/

# search
mongosh audit --eval 'db.audit_events_2026_07.countDocuments()'

# health: the flush-age gauge is the real signal, not lag
curl -s localhost:8088/actuator/health | jq .components.auditArchive
```

The sample payload deliberately contains a card number, a password and an email, so one call
proves masking ran before anything reached immutable storage.

---

## Two settings to know before real traffic

### `audit.validation.mode`

Currently **`LENIENT`** — malformed events are logged with the offending field name and repaired
with placeholders instead of being dead-lettered. That is right while a producer is being wired
up, and wrong afterwards: `unknown` is indistinguishable from a real value once it is in a
seven-year archive.

```yaml
audit:
  validation:
    mode: STRICT     # before production traffic
```

### `audit.archive.retention-days`

Currently **7**, for local testing. Objects written now genuinely cannot be deleted for seven
days. Raise it to your regulatory period in production — and note that raising it does not
retroactively extend objects already written.

---

## Flush behaviour

Records are buffered per partition and written as one object when **any** trigger fires:

| Trigger | Default |
|---|---|
| Record count | 10,000 |
| Buffer size | 16 MiB |
| Age | 5 minutes |
| Hour rollover | always — keeps `hour=` partitions honest for query pruning |

All three size/time triggers are needed. One object per event is unaffordable in metadata terms;
flushing per poll gives useless kilobyte files at low volume, because a poll splits across every
partition the pod owns.

**During a smoke test the age trigger is what fires.** If you do not want to wait five minutes:

```bash
mvn spring-boot:run -Dspring-boot.run.profiles=dev \
  -Dspring-boot.run.arguments=--audit.archive.flush-record-count=10
```

---

## Object layout

```
dt=2026-07-31/hour=14/p05/off-0000012000.jsonl.gz
```

- `dt=` / `hour=` are Hive-style partitions, so Trino prunes on them. **Always filter on `dt`** —
  without it a cold query lists the whole bucket.
- The key is the partition and the **first** offset — not the range. Count and size triggers are
  deterministic on replay, but the age trigger is not, so the same starting offset can yield 3
  records on one attempt and 10 on the next. A range-based key would store that overlap twice;
  this way the retry supersedes the shorter attempt. Combined with the commit watermark being the
  open buffer's first offset, a redelivery always resumes at a key already in use — which is what
  makes at-least-once delivery safe without transactions.
- `windowStart` comes from the broker timestamp, not the wall clock, so a retry across an hour
  boundary cannot file a duplicate under a neighbouring `hour=` prefix.

Object metadata carries the rest:

| Metadata | Purpose |
|---|---|
| `last-offset` | Gap detection — ranges must be contiguous across objects |
| `record-count` | Catches truncation, which a checksum alone cannot |
| `sha256` | Lets an integrity sealer build a Merkle tree without re-downloading every object |

---

## Operating it

**The metric that matters is `audit.archive.seconds_since_flush`, not consumer lag.** Offsets are
committed only after a batch reaches the archive, so lag never reads zero in steady state and is a
poor alarm. A stalled archive shows up in flush age first.

| Alert | Meaning |
|---|---|
| `audit.archive.failures` > 0 | Archive at risk — urgent |
| `audit.archive.seconds_since_flush` > 15 min with records buffered | Archive stalled |
| `audit.dlq.v1` depth > 0 | Events being rejected — investigate |
| `audit.search.failures` rising | Index falling behind; archive unaffected |

`GET /actuator/prometheus` exposes everything.

> **The dead-letter topic holds unmasked data.** Masking runs after validation, so a record
> rejected at parse time was never redacted. Give it the same access controls and retention as
> the ingest topic.

---

## Integrity sealing

A separate mode of the same image, run as a Kubernetes CronJob. It reads object storage only —
never Kafka, never MongoDB.

```bash
# seal everything outstanding
mvn spring-boot:run -Dspring-boot.run.profiles=sealer

# seal one specific day
mvn spring-boot:run -Dspring-boot.run.profiles=sealer \
  -Dspring-boot.run.arguments=--audit.sealer.window=2026-07-31

# verify (recompute and compare; add deep-verify to re-download and re-hash)
mvn spring-boot:run -Dspring-boot.run.profiles=sealer \
  -Dspring-boot.run.arguments="--audit.sealer.mode=verify --audit.sealer.window=2026-07-31 --audit.sealer.deep-verify=true"
```

A CronJob is only "run this command on a schedule", so local testing is the same command the
cluster runs — no Kubernetes needed. `deploy/sealer-cronjob.yaml` has the scheduled version.

### What it produces

```
dt=2026-07-31/_manifests/hour-09.json      ← per-hour: object hashes, offset coverage, Merkle root
dt=2026-07-31/_manifests/daily-root.json   ← 24 hourly roots + yesterday's root, folded into one
```

Manifests are written under the same Object Lock as the data. A manifest an attacker can rewrite
proves nothing — they would simply change the content and the recorded hash together.

**Publish the daily root outside your own infrastructure** — email it, commit it to a repo, put it
in the compliance ticket. Everything else here you control; a 64-character root that left the
building six months ago is the part you cannot quietly revise. The sealer logs it as
`PUBLISH THIS — daily root <date> = <hash>`.

### Why sealing is cheap and verification is not

| | Sealing | Verification |
|---|---|---|
| Reads | Object **metadata** only (`LIST` + `HEAD`) | Downloads objects (`--deep-verify`) |
| Cost | Minutes over millions of objects | Proportional to archive size |
| Answers | "What was here, and what was its recorded hash?" | "Does the content still match that hash?" |

The ingest path writes a SHA-256 into object metadata that it never uses itself. That is what lets
the sealer avoid transferring the archive — and why sealing can be added retroactively over data
written months ago.

### What each layer catches

| Problem | Caught by |
|---|---|
| An object's content changed | Recomputed hash vs manifest (deep verify) |
| An object was deleted | Manifest entry with no matching object |
| **An object was added after sealing** | Object present that the manifest does not list |
| Records never arrived | Offset ranges not contiguous |
| A whole day vanished | Next day's root references a root that is gone |

The third row is the one Object Lock cannot help with. It prevents anything already written from
being changed or removed, but nothing stops a *new* object appearing under a past date — so a
manifest is as much a record of what was **not** there as of what was.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Sealed or verified cleanly |
| `1` | Failed — alert |
| `2` | Completed with warnings: offset gaps, or a late seal |

### A missed run is recoverable

Sealing is a pure function of what is in the archive, so running three days late produces
byte-for-byte the same manifests as running on time. The job finds the last daily root and seals
forward **in order** — order matters, because each daily root embeds the previous one, and sealing
31 before 30 would leave a permanent hole in the chain.

What a late run does cost is a wider window in which an object could have been injected. That is
why lateness is recorded in the manifest (`sealed_late`, `delay_minutes`) rather than hidden, and
why **"no daily root for yesterday" is the alert that matters**.

### Known gap: dead-lettered records

An event that fails validation goes to the DLQ and its offset never reaches the archive, so the
sealer reports a legitimate offset gap. Until the ingest path writes a tombstone for rejected
records, a gap means "cross-check the DLQ", not "definitely lost".

---

## Switching object store

Nothing but configuration — the code uses the AWS SDK `S3Client` against the plain S3 API, with
no vendor SDK anywhere.

```yaml
audit:
  archive:
    endpoint: https://scality.internal:8000
    path-style-access: true     # required for any non-AWS S3 implementation
```

## Switching search store

Implement `AuditSearchStore` — one method, `upsertAll`, idempotent on `eventId`. Nothing
store-specific (`Document`, `IndexRequest`, query builders) may escape the adapter, which is what
keeps an Elasticsearch swap a new class rather than a redesign.

---

## Tests

```bash
mvn test
```

47 tests. The ones worth reading first are `ArchiveBufferManagerTest.Watermark` — the commit
watermark is the subtlest part of the service, since committing an offset for a record that only
exists in a memory buffer would lose it on a crash.
