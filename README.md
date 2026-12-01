# CloudDeck

CloudDeck is a durable pull queue that runs as one Cloudflare Worker
deployment. It owns work protocol v2. Existing workers that use the same
protocol can talk to CloudDeck without change.

CloudDeck can use caller-operated external workers or optional
[managed worker pools](docs/managed-worker-pools.md). Managed pools add explicit provider capacity,
one-time worker bootstrap, durable launch recovery, teardown, and exact absence proof.

Read the [security policy](SECURITY.md) before using a rented GPU provider.
Treat Vast.ai hosts as untrusted. Never send a GitHub credential or another
reusable service credential to a Vast worker. Put private worker images in a
dedicated registry that contains only Vast images. Give Vast only a
short-lived, pull-only credential, and deploy by signed digest. Public images
are optional.

Cloudflare R2 access also uses only a run-scoped temporary credential with no
more than 24 hours remaining, or an object-specific presigned URL. Never put a
reusable R2 parent credential in CloudDeck or a worker profile.

Each queue lives in its own SQLite-backed Durable Object. The object owns every
durable decision for that queue: authentication, unit state, leases, mutation
replay, the event audit, and lease expiry.

## Architecture

```
                    ┌──────────────────────────────────────┐
                    │  Worker gateway (stateless)          │
  HTTP request ────▶│  routes, route-specific body limits │
                    │  admin + operator secret checks      │
                    └──────────────┬───────────────────────┘
                                   │ forwards the exact request bytes
                                   │ QUEUES.get_by_name(queue_id)
                    ┌──────────────▼───────────────────────┐
                    │  QueueDurableObject (one per queue)  │
                    │  SQLite storage:                     │
                    │    queue, units, leases,             │
                    │    mutations, workers, admissions,   │
                    │    unit events                       │
                    │  worker credential verifier          │
                    │  one alarm for the next deadline     │
                    └──────────────────────────────────────┘

                    ┌──────────────────────────────────────┐
                    │ QueueCatalogDurableObject            │
                    │ initialized queue ids + labels       │
                    └──────────────────────────────────────┘

                    ┌──────────────────────────────────────┐
                    │ WorkerProfileCatalogDurableObject    │
                    │ immutable launch profiles            │
                    └──────────────────────────────────────┘

                    ┌──────────────────────────────────────┐
                    │ ManagedWorkerPoolDurableObject       │
                    │ provider lifecycle + absence proof   │
                    └──────────────────────────────────────┘
```

The gateway holds transport concerns only. It checks the two deployment secrets,
picks the Durable Object named by the queue id, and forwards the request body
byte for byte. Byte-exact forwarding matters because a completion's retained
result is identified by the SHA-256 of its exact JSON bytes, including
whitespace and key order.

The Durable Object runs one request at a time. Every transition performs its
reads and writes in one uninterrupted synchronous run, so Cloudflare commits the
whole transition as one atomic storage transaction.

**Alarm-driven expiry.** Each object keeps a single alarm set to the earliest
queue deadline, active lease expiry, or capability admission expiry. When it
fires, the object ends every due lease, applies retry and deadline policy,
prunes expired admissions and old renewal replay records, and reschedules
itself. Reaping is driven by durable conditions rather than by the alarm, so a
repeated alarm delivery changes nothing. A mutation arms the alarm before it
commits rather than after, so it can be scheduled earlier than that target for
a while; the handler reconciles the exact target when it runs. The claim path
reaps as well, so an expired lease is recovered even if an alarm is late. If an
alarm handler fails, it schedules a retry 30 seconds later.

**Mutation replay.** Every mutating action carries a caller-supplied UUIDv7
`mutation_id`. For `renew`, `complete`, `fail`, `cancel`, `requeue`, and
`set_max_active_leases`, the object stores the operation, a digest of the exact
request content, and the outcome. A repeated delivery returns the stored
outcome instead of applying the change twice. The same id with different
content is rejected with `mutation_conflict`. `claim` replays through its issued
lease instead of a stored record.

## Deployment

### Prerequisites

- Rust stable with the `wasm32-unknown-unknown` target:
  `rustup target add wasm32-unknown-unknown`
- `worker-build` 0.8.5: `cargo install worker-build --version 0.8.5 --locked`
- Node.js, for `npx wrangler`
- A Cloudflare account that can create Durable Objects

### Secrets

External queues need two secrets. Each must be 32 to 256 visible ASCII bytes,
and the two values must differ.

```sh
openssl rand -hex 32                       # generate a value for each
npx wrangler secret put CLOUDECK_ADMIN_TOKEN
npx wrangler secret put CLOUDECK_OPERATOR_TOKEN
```

Managed pools also need the bootstrap signing key and public CloudDeck URL. Configure the Modal
or Vast.ai adapter URL and token for each provider that you enable. See
[Managed worker pools](docs/managed-worker-pools.md#configure-managed-pools).

If either secret is missing, malformed, or equal to the other, the deployment
answers an authenticated `GET /v1/ready` with 503 and rejects every other route.
The reason goes to the Worker log only; the response body never says which
secret is wrong.

### Deploy

```sh
just deploy      # npx wrangler deploy
```

Wrangler runs the build command from `wrangler.toml`
(`worker-build crates/cloudeck-worker --release --out-dir ../../build`) before
uploading.

### First deploy and the migration entry

`wrangler.toml` declares the Durable Object class and its migration:

```toml
[durable_objects]
bindings = [
  { name = "QUEUES", class_name = "QueueDurableObject" },
  { name = "QUEUE_CATALOG", class_name = "QueueCatalogDurableObject" },
  { name = "WORKER_PROFILES", class_name = "WorkerProfileCatalogDurableObject" },
  { name = "MANAGED_POOLS", class_name = "ManagedWorkerPoolDurableObject" },
]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["QueueDurableObject"]

[[migrations]]
tag = "v2"
new_sqlite_classes = ["QueueCatalogDurableObject"]

[[migrations]]
tag = "v3"
new_sqlite_classes = ["WorkerProfileCatalogDurableObject"]

[[migrations]]
tag = "v4"
new_sqlite_classes = ["ManagedWorkerPoolDurableObject"]
```

The `v1` migration creates `QueueDurableObject` as a SQLite-backed class on the
first deploy. Keep the entry in place for every later deploy and do not change
its tag or move the class name to `new_classes`; the storage backend of an
existing class cannot be changed. Add a new `[[migrations]]` entry with a new
tag only when a future change needs one.

The `v2` migration adds the deployment-wide queue catalog. New queue creation
registers the queue automatically. Use `PUT /v1/queues/{queue_id}` once for an
existing queue that was created before this migration.

Capability admission adds an application SQL table, not a Durable Object class
migration. Deploy this CloudDeck version before you create a capability-bound
queue or start a typed worker that requires the handshake route.
Existing queue requests have no capability binding and keep their old behavior.

Queue claim pause state uses an ordered application SQL migration. Existing
queues open claims by default. The Durable Object applies this migration when
it next receives a request; it does not need a Wrangler class migration.

## Local development

```sh
just check       # Rust checks, Modal tests, WASM build, and dashboard checks
just fmt         # cargo fmt --all -- --check
just clippy      # cargo clippy --workspace --all-targets --all-features -- -D warnings
just test        # cargo test --workspace --all-targets --all-features
just modal-test  # Modal adapter unit tests
just wasm        # worker-build only
just dev         # npx wrangler@4.120.1 dev
just dashboard-install # install dashboard packages
just dashboard   # dashboard only on http://127.0.0.1:5173
just dashboard-deploy # build and deploy the dashboard Worker
just dev-all     # API and dashboard together
```

`wrangler dev` reads secrets from `.dev.vars` in the repository root. The file
is git-ignored. Create it with these values:

```
CLOUDECK_ADMIN_TOKEN=<32 to 256 visible ASCII bytes>
CLOUDECK_OPERATOR_TOKEN=<a different value>
CLOUDECK_API_BASE_URL=https://cloudeck-control-plane.<your-subdomain>.workers.dev
CLOUDECK_ACCESS_TEAM_DOMAIN=https://<team-name>.cloudflareaccess.com
CLOUDECK_ACCESS_AUD=<64-character Access application audience>
CLOUDECK_ACCESS_EMAIL=operator@example.com
VAST_API_KEY=<optional read-only Vast.ai instance key>
```

Copy `.dev.vars.example` to `.dev.vars` and replace the token values and Access
placeholders. The local dashboard uses the deployed CloudDeck API by default. Set
`CLOUDECK_API_BASE_URL=http://127.0.0.1:8787` when you need the local Wrangler
store. The SvelteKit dashboard reads the operator token only on its server. It
does not send the token to the browser. The Vite development server listens on
the LAN and permits unauthenticated HTTP only from loopback and private-network
addresses. Production builds do not include the private-network exception.

`VAST_API_KEY` is optional and is read only by the dashboard server. It shows
live Vast.ai instance state for a worker that reported a provider instance id.
Use a key restricted to instance reads. Without the key the worker view still
works and the provider panel reports that the key is not configured.

### Dashboard access and deployment

The deployed dashboard requires a valid Cloudflare Access application token on
every page and `/api` request. It verifies the signature, issuer, application
audience, time bounds, application token type, and exact allowed email before it
serves a response. Missing Access configuration makes the dashboard fail closed.

Create a GitHub OAuth application for Cloudflare Access with these URLs:

```text
Homepage: https://<team-name>.cloudflareaccess.com
Callback: https://<team-name>.cloudflareaccess.com/cdn-cgi/access/callback
```

Add GitHub as the only Zero Trust identity provider.

Deploy the initial dashboard Worker:

```sh
just dashboard-deploy
```

This first version has no Access configuration and returns `503` for every
non-loopback dashboard page and API request.

Create a self-hosted Access application for the dashboard hostname that you
set in `dashboard/wrangler.jsonc`. Use one policy with these values:

| Setting | Value |
| --- | --- |
| Action | Allow |
| Include email | `operator@example.com` |
| Require login method | GitHub |
| Session duration | 24 hours |
| Instant authentication | enabled |
| Bypass policies | none |

Copy the application audience and team domain into a private environment file
outside the repository:

```dotenv
CLOUDECK_ACCESS_TEAM_DOMAIN=https://<team-name>.cloudflareaccess.com
CLOUDECK_ACCESS_AUD=<64-character Access application audience>
CLOUDECK_ACCESS_EMAIL=operator@example.com
CLOUDECK_OPERATOR_TOKEN=<operator token>
VAST_API_KEY=<optional read-only Vast.ai instance key>
```

Upload all dashboard secrets in one change:

```sh
cd dashboard
pnpm exec wrangler secret bulk /absolute/path/to/dashboard-production.env
```

Cloudflare Access protects the dashboard Worker at the edge. The server verifier
is a second check and automatically follows Access signing-key rotation. Do not
add an Access bypass for `/api`; those routes can inspect and control queues.

The deployed dashboard uses the `CLOUDECK_API` service binding to call the
`cloudeck-control-plane` Worker inside Cloudflare. It still sends the operator
bearer token on every request, so the API applies its normal machine
authorization. The public `CLOUDECK_API_BASE_URL` is only the local-development
fallback.

The separate `cloudeck-control-plane` Worker remains a machine API. It rejects
every operation unless the caller presents the required admin, operator,
queue-scoped worker, or signed bootstrap credential. Do not put an interactive Access login in front of
the complete machine API because that would block workers, managed bootstrap,
and the operator CLI.

The dashboard shows registered queues, queue health, workers, unit pages, unit
event details, and whether claims are open or paused. It can show only active
queues and clear finished queue registrations without deleting their results.
It also supports the active lease limit, queue cancellation, and failed-unit
requeue. Each worker row shows its latest GPU telemetry and can expand to the
retained log tail. The queue list reads one bounded overview page instead of
issuing a browser request for every queue. Status polling pauses while the
browser tab is hidden, and the last successful data stays visible when a later
request fails.

The queue transitions are plain synchronous functions over a storage trait, so
`just test` exercises them on the host without the Workers runtime.

## Operator CLI

Install the native operator CLI from this workspace:

```sh
cargo install --path crates/cloudeck-cli
```

The CLI reads named profiles from `cloudeck/config.toml` in the operating
system configuration directory. Use `--config` or `CLOUDECK_CONFIG` to select
another file.

```toml
default_profile = "prod"

[profiles.prod]
api_base_url = "https://cloudeck.example.workers.dev"
operator_token = "replace-with-the-operator-token"
```

On Unix, a configuration file that contains a token must not be readable by
the group or other users. `CLOUDECK_PROFILE` selects a profile. The
`CLOUDECK_API_BASE_URL` and `CLOUDECK_OPERATOR_TOKEN` environment variables
override the selected profile fields. The CLI never prints the operator token.

```sh
export CLOUDECK_ADMIN_TOKEN=<administrator-token>
cloudeck queue create --request ./queue.json --worker-token-file ./worker-token.txt
cloudeck queue status <queue-id>
cloudeck queue scale <queue-id> --leases 8
cloudeck queue findings <queue-id>
cloudeck queue export <queue-id> --output ./results --verify
cloudeck worker list <queue-id>
cloudeck worker logs <worker-id> --queue <queue-id>
cloudeck unit inspect <unit-id>
cloudeck queue pause <queue-id>
cloudeck queue resume <queue-id>
cloudeck queue cancel <queue-id> --yes
cloudeck profile list
cloudeck profile show <profile-id>
cloudeck pool status <pool-id>
cloudeck pool cancel <pool-id> --yes
```

Use `--json` for one machine-readable JSON document. Mutating commands generate
one UUIDv7 mutation identity and reuse it for safe retries. Use
`--mutation-id <uuid>` to retry an earlier uncertain outcome.

`worker list` shows each worker's freshness, last observation time, and latest
GPU telemetry. `worker logs` reads that worker's retained log tail as
`HH:MM:SS out|err|sys text` in UTC, and prints the resume cursor when more lines
remain. Use `--after <sequence>` to continue from a cursor, `--limit <count>`
for a smaller page, and `--follow` to keep printing new lines until you
interrupt the command. Follow polls every 2 seconds and reads without waiting
while a backlog remains.

Unit identifiers are scoped to a queue. Without `--queue`, `unit inspect`
searches the registered queue catalog and rejects an ambiguous identifier. Use
`--queue <queue-id>` to select one queue directly.

Pausing stops new lease creation. Active leases can still renew, complete, or
fail. Resume opens new claims again. Cancellation always needs `--yes`.

`queue create` reads the immutable queue request and ordered units from the
request document. It reads the worker token from a separate owner-only file, so
the token does not enter the queue document or command line.

An export writes exact retained result bodies under `results/`. Its version 2
manifest records the authenticated queue definition, its canonical request JSON,
unit identities, ordinals, digests, capture state, and verification status. The
output path must not exist. An active or changing queue
produces a partial capture. With `--verify`, a digest mismatch or a result body
that was not retained produces a nonzero exit after the package is written. On
Unix, export directories use mode `0700` and export files use mode `0600`.
If the package is published but the catalog update fails, the command keeps the
package, reports a warning, and returns the export result.

CloudDeck controls queue leases. This CLI does not create Vast.ai or RunPod
instances. Use the provider tools to create those worker instances, or let
CloudDeck create them: a managed pool with a `vast_ai` worker profile creates
and terminates the exact Vast.ai instances for you. See
[Managed worker pools](docs/managed-worker-pools.md).

### Automatic provider cleanup

Use the cleanup command for future campaigns. It waits for the queue, shuts down
only the exact provider instance ids in the plan, confirms that each instance is
absent, and then exports and verifies every retained result. A failed queue, a
status error, or the configured wait limit also starts provider cleanup but does
not export results. The local state file is private, written atomically, and
keeps confirmed-absent ids so a rerun is idempotent after an interrupted
request.

```sh
export CLOUDECK_OPERATOR_TOKEN='...'
export VAST_API_KEY='...'
cloudeck cleanup --plan ./campaign-cleanup.toml
```

The plan contains no credential:

```toml
queue_id = "01912345-6789-7abc-8def-0123456789ab"
api_base_url = "https://cloudeck.example.workers.dev"
results_path = "./campaign-results.jsonl"
state_path = "./campaign-cleanup-state.json"
poll_interval_seconds = 30
maximum_wait_seconds = 21600

[provider]
kind = "vast_ai"
instance_ids = [101, 102]
```

`VAST_API_KEY` is used only in the process environment and is never written to
state or output. A provider DELETE response is not completion evidence. The CLI
checks each exact instance until Vast.ai reports that it is absent. Other
provider failures remain visible in the state and catalog operation status;
rerun the same plan to retry only ids that are not confirmed absent. Do not use
this command with a live campaign unless its exact queue, result path, state
path, and provider ids are intentionally configured.

## Routes and authority

| Route | Authority | Purpose |
| --- | --- | --- |
| `GET /v1/ready` | admin or operator | deployment configuration check |
| `POST /v1/queues` | admin | create one queue |
| `GET /v1/queues` | operator | list registered queues |
| `GET /v1/queue-overviews` | operator | list registered queues with compact status and controls |
| `GET /v1/queues/{queue_id}` | operator | read one queue catalog entry and its external operations |
| `GET /v1/queues/{queue_id}/identity` | admin or operator | read the immutable queue identity |
| `GET /v1/queues/{queue_id}/definition` | admin or operator | read the complete immutable queue request and digest |
| `PUT /v1/queues/{queue_id}` | operator | register an existing queue or set its label |
| `DELETE /v1/queues/{queue_id}` | operator | remove a terminal queue registration without deleting queue data |
| `PUT /v1/queues/{queue_id}/operations/{kind}` | operator | report result-export or provider-cleanup progress |
| `POST /v1/managed-queues` | admin | create one managed queue and pool |
| `GET /v1/managed-pools/{pool_id}` | admin or operator | read managed-pool status |
| `POST /v1/managed-pools/{pool_id}/cancel` | operator | cancel a managed pool |
| `GET /v1/worker-profiles` | admin or operator | list worker profiles |
| `GET /v1/worker-profiles/{profile_id}` | admin or operator | read one worker profile |
| `POST /v1/worker-profiles` | admin | create one immutable worker profile |
| `GET /v1/status?queue_id=…` | operator or worker | queue status |
| `POST /v1/work` | worker or operator, per action | protocol v2 actions |
| `POST /v1/work/handshake` | worker | capability negotiation |
| `POST /v1/work/bootstrap` | signed, live, unspent bootstrap token | exchange for managed-worker authority |

Admin, operator, and worker credentials travel in the `Authorization` header as
`Bearer <token>`. The managed bootstrap route receives its signed, expiring,
one-time token in the strict request body.

`GET /v1/queue-overviews` accepts the same `limit` and
`before_queue_id` paging fields as the queue catalog. Each ordered entry has
either a compact `status` with its summary, active lease limit, and claim mode,
or a bounded `status_error`. One unavailable queue does not fail the page. Use
`GET /v1/status` when one queue needs its complete worker list.

There are three separate authorities.

**Admin** (`CLOUDECK_ADMIN_TOKEN`) owns deployment setup. It creates queues and
worker profiles, reads immutable setup records and managed-pool status, and
checks readiness. It cannot read queue status or run a work action.

**Operator** (`CLOUDECK_OPERATOR_TOKEN`) reads full status for any queue in the
deployment and runs the intervention and deep-inspection actions:
`worker_summaries`, `worker_logs`, `queue_controls`, `queue_claim_control`,
`unit_summaries`, `unit_results`, `unit_inspection`, `cancel`, `requeue`,
`set_max_active_leases`, and `set_queue_claim_mode`. It cannot claim, renew,
complete, or fail work.

**Worker token** is scoped to one queue and is chosen by the admin when the
queue is created. Only its SHA-256 verifier is stored, inside that queue's
Durable Object; the plaintext value never reaches durable state or a log. The
gateway cannot recognize it, so it forwards the credential to the object, which
verifies it against the stored hash in constant time. A worker token runs
`register`, `claim`, `renew`, `complete`, `fail`, `heartbeat`,
`publish_worker_observation`, and `queue_summary`, and reads the reduced form of
`GET /v1/status`.

An operator cannot call `queue_summary` over `/v1/work`; the operator view of
the same data is `GET /v1/status`.

## Operator guide

### Readiness

```sh
curl -s \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  https://cloudeck.example.workers.dev/v1/ready
```

```json
{"ready": true}
```

200 means both deployment secrets are present, well formed, and distinct. 503
with `{"ready": false}` means they are not, and every authenticated route will
fail until they are fixed.

### Creating a queue

`POST /v1/queues` needs the admin token. The body has three fields: the
immutable queue policy, the complete ordered unit manifest, and the plaintext
worker token for this queue.

Creation is idempotent by content: the queue id, the policy digest, and the
worker token decide the answer before anything else is validated. Sending the
identical body again returns `created: false`, even after the queue's deadline
has elapsed. Sending a different queue policy or a different worker token for a
queue id that already exists returns 409 `mutation_conflict`. The manifest is
covered by the policy through `manifest_digest`, and a manifest that does not
match its declared digest is rejected with 400 `invalid_request` when the queue
is created.

For the CLI, put `request` and `units` in one JSON document and keep the worker
token in a separate file. On Unix, that token file must deny group and other
access.

External workers load these four values from their deployment environment:

```text
CLOUDECK_API_BASE_URL=https://cloudeck.example.workers.dev
CLOUDECK_WORK_QUEUE_ID=<queue-uuid-v7>
CLOUDECK_WORKER_ID=<stable-queue-scoped-worker-id>
CLOUDECK_WORK_CREDENTIAL=<queue-worker-token>
```

#### Computing the digests

The request contains four kinds of digest values: one workload revision, one
manifest digest, one shared-payload digest, and one digest for each unit
payload.
`workload_revision` identifies the workload build. `manifest_digest`,
`workload_payload_digest`, and each unit's `payload_digest` are checked against
the data you send.

`workload_payload_digest` is the SHA-256 of the shared `workload_payload` as
canonical compact JSON. CloudDeck sends this same payload with every
assignment.

`payload_digest` for each unit is the SHA-256 of the unit payload as canonical
compact JSON: no whitespace, object keys in lexicographic order. The service
recomputes it from the parsed payload, so the formatting of the payload inside
your request body does not matter, only its content.

```sh
echo '{"range":[0,10]}' | jq -cS . | tr -d '\n' | shasum -a 256
# 1b1552f1c992ebc8787db19bc5ee934a6cee41b6138f860b6d0cfd81f121c27c
```

`manifest_digest` is the SHA-256 of a compact JSON array with one entry per
unit, in manifest order. Each entry holds exactly `unit_id`, `ordinal`,
`payload_digest`, and `progress_total`, in that order, and `progress_total` is
`null` when the unit declares no total. Entry keys keep this order; do not sort
them. The array is hashed as UTF-8 with non-ASCII characters left unescaped, so
a unit id outside ASCII must not be written as a `\u` escape.

```python
import hashlib, json

units = [
    {"unit_id": "chunk-0", "ordinal": 0,
     "payload_digest": "1b1552f1c992ebc8787db19bc5ee934a6cee41b6138f860b6d0cfd81f121c27c",
     "progress_total": 10},
    {"unit_id": "chunk-1", "ordinal": 1,
     "payload_digest": "6fe63fee2736fdcf5e79981630c6386309e1519e260566bc916d40bf72bf21ac",
     "progress_total": 10},
]
manifest = json.dumps(units, separators=(",", ":"), ensure_ascii=False)
print(hashlib.sha256(manifest.encode()).hexdigest())
# e5ed4eed9e59f221c01135c3defa261b61533553a765db1bb8914a3c330f6642
```

`workload_revision` identifies the exact build that runs the queue. It is opaque
to CloudDeck, which checks only that it is 64 lowercase hexadecimal digits. Hash
whatever bytes identify your workload revision.

```sh
printf 'example-workload@1' | shasum -a 256
# d106c8e9bdeb0f9845166341e9f247fe3d1623fa3951c3e30ed579ff6ec6eda1
```

#### Worked example

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/queues \
  -H "Authorization: Bearer $CLOUDECK_ADMIN_TOKEN" \
  -H 'content-type: application/json' \
  -d @queue.json
```

`queue.json`:

```json
{
  "request": {
    "queue_id": "01912345-6789-7abc-8def-0123456789ab",
    "workload_revision": "d106c8e9bdeb0f9845166341e9f247fe3d1623fa3951c3e30ed579ff6ec6eda1",
    "manifest_digest": "e5ed4eed9e59f221c01135c3defa261b61533553a765db1bb8914a3c330f6642",
    "payload_schema": "example/range-v1",
    "workload_payload": { "campaign": "example" },
    "workload_payload_digest": "2f80f56b368b88ab532b351fd22f3a90ba41140344c7b68dd353c06bf9d7cf74",
    "max_payload_bytes": 65536,
    "lease_duration_seconds": 60,
    "retry_policy": {
      "max_attempts": 3,
      "retry_worker_failures": true,
      "retry_deadline_exceeded": false
    },
    "progress_unit": "items",
    "result_policy": { "mode": "retain_json", "max_bytes": 65536 },
    "deadline_unix_seconds": 2000000000,
    "max_active_leases": 8
  },
  "units": [
    {
      "unit_id": "chunk-0",
      "ordinal": 0,
      "payload": { "range": [0, 10] },
      "payload_digest": "1b1552f1c992ebc8787db19bc5ee934a6cee41b6138f860b6d0cfd81f121c27c",
      "progress_total": 10
    },
    {
      "unit_id": "chunk-1",
      "ordinal": 1,
      "payload": { "range": [10, 20] },
      "payload_digest": "6fe63fee2736fdcf5e79981630c6386309e1519e260566bc916d40bf72bf21ac",
      "progress_total": 10
    }
  ],
  "worker_token": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

Response:

```json
{
  "queue_id": "01912345-6789-7abc-8def-0123456789ab",
  "created": true,
  "state": "active"
}
```

#### Parallelize a long search across GPUs, with live progress

A single work unit holds one active lease at a time, so it runs on exactly one
worker. Submitting a large search, such as a full passphrase keyspace, as one
unit prevents a second GPU from joining the queue, and the dashboard shows
`0 / 1` with no rate until that one unit finishes. Split the keyspace into many
units at creation instead.

Two things make a sharded queue report live progress:

1. Declare `progress_unit` on the queue (for example `"checks"` or `"keys"`),
   then give each unit a `progress_total` equal to the number of items in its
   shard. A unit may declare `progress_total` only when the queue declares a
   `progress_unit`.
2. In the workload handler, call `report_progress` after each batch with the
   running completed count and an optional rate. CloudDeck ships the latest
   value on the next lease renewal, so the dashboard progress bar and the queue
   `aggregate_rate` and `eta_seconds` advance across partially complete shards.

```rust
// inside WorkloadHandler::execute, for a shard that declared progress_total = total
let mut done = 0_u64;
for batch in shard.batches() {
    done += batch.check(&assignment)?;
    let rate = WorkRate::new(batch.checks_per_second()).ok();
    let _ = context.report_progress(WorkProgress::new(done, assignment.progress_total, rate)?);
}
```

Set `max_active_leases` to the number of GPUs you want running at once so the
shards fan out. Units are fixed at creation and cannot be added later, so choose
the shard count up front; the manifest holds 1 to 1,000,000 units, but the
8 MiB creation-request limit is the practical ceiling (tens of thousands of
shards). To add more work, create a new queue.

#### Add an operator label

Queue IDs are durable identities, not useful operator descriptions. After queue
creation, every application should set a short label that says which product,
operation, and role own the queue. The label is mutable catalog metadata. It
does not change the immutable queue request or its digest.

```sh
curl -s -X PUT \
  https://cloudeck.example.workers.dev/v1/queues/01912345-6789-7abc-8def-0123456789ab \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"label":"Valibench · phase-control-smoke · server"}'
```

Labels must contain 1 to 80 trimmed UTF-8 bytes without control characters.
Use the same deterministic label when an idempotent queue-creation request is
replayed. Rust clients can call `WorkClient::set_queue_label` with an operator
endpoint. The dashboard uses the label as the queue name and keeps the UUID as
secondary identity.

Field notes:

- `queue_id` and every `mutation_id` are canonical lowercase UUIDv7 values. The
  queue id also names the Durable Object.
- `ordinal` must equal the unit's zero-based position, unit ids must be unique,
  and the manifest must hold 1 to 1,000,000 units.
- `progress_unit` may be omitted or `null`. A unit may declare
  `progress_total` only when the queue declares a `progress_unit`.
- `result_policy` is either `{"mode": "digest_only"}` or
  `{"mode": "retain_json", "max_bytes": N}`. Under `digest_only`, a completion
  that carries a result body is rejected with `result_rejected`.
- `max_payload_bytes` applies independently to the shared `workload_payload` and
  to each unit's `payload`. Each serialized JSON value must fit within the
  limit.
- `required_capability` is optional. When present, it binds the queue to one
  canonical worker capability digest and one workload identity. The identity
  must use worker protocol version 2. A bound worker must complete the
  capability handshake before it can register or claim work.
- `deadline_unix_seconds` is an absolute Unix time in whole seconds. It must be
  in the future at creation time and no more than 100 years away, which catches
  a millisecond timestamp sent where seconds were meant.
- `max_active_leases` sets the initial active-lease limit. An operator can
  change the current limit after queue creation.
- `retry_policy.retry_worker_failures` covers the `worker_unavailable` and
  `handler_failed` categories. `retry_deadline_exceeded` covers
  `deadline_exceeded`. The three invalid-work categories are never retried.
- `worker_token` follows the same format as the deployment secrets: 32 to 256
  visible ASCII bytes. It must differ from both deployment secrets, because a
  worker token equal to one of them would give every worker on the queue
  deployment-wide authority; a token that matches is rejected with
  `invalid_request`. Give it to the workers for this queue and keep a copy;
  CloudDeck stores only its SHA-256 verifier and cannot return it later.
- Unknown JSON fields are rejected everywhere.

### Queue status

```sh
curl -s "https://cloudeck.example.workers.dev/v1/status?queue_id=01912345-6789-7abc-8def-0123456789ab" \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN"
```

An operator receives the full view:

```json
{
  "summary": {
    "queue_id": "01912345-6789-7abc-8def-0123456789ab",
    "state": "active",
    "total_units": 2,
    "pending_units": 1,
    "leased_units": 1,
    "completed_units": 0,
    "failed_units": 0,
    "cancelled_units": 0,
    "reschedule_count": 0,
    "attempt_count": 1,
    "active_workers": 1,
    "stale_workers": 0,
    "aggregate_rate": 1.5,
    "eta_seconds": 11
  },
  "workers": [
    {
      "worker_id": "worker-a",
      "state": "active",
      "last_seen_unix_seconds": 1785000000,
      "active_unit_id": "chunk-0",
      "active_lease_id": "9f2c1d7e4b8a05633e11c2d4a6f70981",
      "progress": { "completed_units": 4, "total_units": 10, "rate": 1.5 }
    }
  ]
}
```

The same route with a worker token returns a reduced view with no rates,
estimates, or worker identities: `queue_id`, `state`, `total_units`,
`pending_units`, `leased_units`, `completed_units`, `failed_units`, and
`cancelled_units`.

`aggregate_rate` sums the rates of fresh active leases, and `eta_seconds` is
present only when the queue declares a `progress_unit`, a rate is available, and
work remains. A worker counts as fresh while its latest observation is within
twice the queue's lease duration.

Queue states are `active`, `cancelling`, `completed`, `failed`, `cancelled`, and
`deadline_exceeded`. Unit states are `pending`, `leased`, `completed`, `failed`,
and `cancelled`.

### Listing work units

`unit_summaries` returns a bounded page in manifest order. The optional
`states` array filters the page, and `after_ordinal` continues from the prior
response. Summary rows contain state-specific lease, result, or failure data,
but do not contain unit payloads or retained result bodies.

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/work \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "version": 2,
    "action": "unit_summaries",
    "payload": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "states": ["failed"],
      "limit": 50
    }
  }'
```

### Inspecting one unit

`unit_inspection` returns one unit, its retained result, and a bounded ascending
page of its events. It needs the operator token. The result stays in its exact
stored JSON representation, including whitespace and key order, so an audit
client can verify `result_digest` against the response bytes.

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/work \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "version": 2,
    "action": "unit_inspection",
    "payload": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "unit_id": "chunk-0",
      "after_event_sequence": 0,
      "event_limit": 64
    }
  }'
```

```json
{
  "version": 2,
  "result": "unit_inspection",
  "payload": {
    "queue_id": "01912345-6789-7abc-8def-0123456789ab",
    "unit_id": "chunk-0",
    "state": "completed",
    "attempt_count": 1,
    "result_digest": "80cfd8dcf25ffbfcfd7696107c6bded8d73e16537ae6a15f542e4846340a90dd",
    "result": { "matched": 3 },
    "failure_category": null,
    "failure_reason": null,
    "events": [
      { "sequence": 1, "lease_id": null, "kind": "created",
        "observed_at_unix_seconds": 1784999900, "detail": null },
      { "sequence": 3, "lease_id": "9f2c1d7e4b8a05633e11c2d4a6f70981",
        "kind": "assigned", "observed_at_unix_seconds": 1784999940,
        "detail": "worker=worker-a attempt=1" },
      { "sequence": 4, "lease_id": "9f2c1d7e4b8a05633e11c2d4a6f70981",
        "kind": "completed", "observed_at_unix_seconds": 1785000000,
        "detail": "80cfd8dcf25ffbfcfd7696107c6bded8d73e16537ae6a15f542e4846340a90dd" }
    ],
    "next_event_sequence": 4
  }
}
```

`after_event_sequence` may be omitted on the first page; it defaults to 0. For
the next page, send back the `next_event_sequence` you received. `event_limit`
is required and must be 1 to 256. `result` is present only when the queue
retains bodies and the unit completed.

Event kinds are `created`, `assigned`, `completed`, `failed_retryable`,
`failed_terminal`, `cancelled`, `deadline_failed`, `lease_expired_requeued`,
`lease_expired_terminal`, and `operator_requeued`. Sequence numbers are
queue-wide, so one unit's events are not consecutive.

### Listing completed results

`unit_results` returns completed units in manifest order. Each row contains the
accepted digest and the exact retained JSON body when queue policy kept it. A
digest-only completion has `result: null`. The service applies both a 256-row
limit and a 4 MiB page budget.

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/work \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "version": 2,
    "action": "unit_results",
    "payload": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "limit": 256
    }
  }'
```

Continue with `after_ordinal` set to the returned `next_after_ordinal`. A live
queue can complete an earlier unit after a page has passed its ordinal, so a
multi-page read of a live queue is a partial traversal rather than a snapshot.

### Changing the active lease limit

`queue_controls` reads the current `max_active_leases` value.
`set_max_active_leases` changes it with a UUIDv7 mutation id. Increasing the
limit permits more claims. Decreasing it does not revoke active leases; new
claims wait until the active count is below the new limit. The update is
accepted while a queue is `active` or `failed`.

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/work \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "version": 2,
    "action": "set_max_active_leases",
    "payload": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "mutation_id": "01912345-6789-7abc-8def-0123456789b1",
      "max_active_leases": 16
    }
  }'
```

### Pausing and resuming new claims

`queue_claim_control` reads whether new claims are `open` or `paused`.
`set_queue_claim_mode` changes that control with a UUIDv7 mutation id.
Pausing does not revoke an active lease. Lease renewal, completion, failure,
expiry, and the queue deadline continue normally.

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/work \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "version": 2,
    "action": "set_queue_claim_mode",
    "payload": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "mutation_id": "01912345-6789-7abc-8def-0123456789b4",
      "claim_mode": "paused"
    }
  }'
```

An existing claim replay still returns its active lease while the queue is
paused. A failed queue can be paused before units are requeued, and the pause
remains in force after the queue becomes active again.

### Cancelling a queue

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/work \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "version": 2,
    "action": "cancel",
    "payload": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "mutation_id": "01912345-6789-7abc-8def-0123456789b2"
    }
  }'
```

```json
{"version":2,"result":"cancelled","payload":{"mutation_id":"01912345-6789-7abc-8def-0123456789b2"}}
```

Cancellation is immediate for pending units and draining for leased ones. Every
pending unit becomes `cancelled` at once and the queue moves to `cancelling`. A
worker that holds a lease learns about the cancellation from its next `renew`,
which answers `queue_cancelled: true` and ends the lease. Once no unit is
pending or leased, the queue becomes `cancelled`.

Cancelling a queue that already reached a terminal state changes nothing and
still returns a receipt. A completion sent after the queue leaves `active` is
rejected with `queue_closed`.

### Requeueing failed units

```sh
curl -s -X POST https://cloudeck.example.workers.dev/v1/work \
  -H "Authorization: Bearer $CLOUDECK_OPERATOR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "version": 2,
    "action": "requeue",
    "payload": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "mutation_id": "01912345-6789-7abc-8def-0123456789b3",
      "unit_ids": ["chunk-0", "chunk-1"]
    }
  }'
```

```json
{"version":2,"result":"requeued","payload":{"mutation_id":"01912345-6789-7abc-8def-0123456789b3","requeued_units":1}}
```

The selection holds 1 to 10,000 unit ids with no duplicates. Every selected unit
must currently be `failed` or `pending`; any other state rejects the whole
request with `unit_not_requeueable` and changes nothing. Units that are already
pending are skipped, so `requeued_units` counts only the failures that moved
back to pending. Requeueing into a `cancelling` or `cancelled` queue is rejected
with `queue_closed`. If a requeue revives a queue that had reached a terminal
state, the queue returns to `active`.

A requeue `mutation_id` is bound to the exact list you sent, in the order you
sent it. Retry a delivery with the identical list to replay it; a different list
under the same id returns `mutation_conflict`.

## Worker guide

### Capability handshake

A worker can publish a bounded capability document. The document declares its
worker protocol versions, workload family, application schema versions, payload
and result limits, progress behavior, cancellation support, and resume support.
CloudDeck hashes one canonical encoding of this document with SHA-256.

A queue can bind the digest and required identity at creation:

```json
"required_capability": {
  "capability_digest": "d8dff1cc4f930ff252676f62f66b879c10f3b3507bd89ae3cde5276730c95db0",
  "identity": {
    "protocol_version": 2,
    "workload_family": "recoverme",
    "request_schema": 2,
    "result_schema": 1,
    "proof_schema": 1
  }
}
```

Before `register` or `claim`, send the worker document to
`POST /v1/work/handshake` with the queue worker token:

```json
{
  "version": 2,
  "queue_id": "01912345-6789-7abc-8def-0123456789ab",
  "worker_id": "worker-a",
  "capabilities": {
    "protocol_versions": [2],
    "workload_family": "recoverme",
    "request_schemas": [2],
    "result_schemas": [1],
    "proof_schemas": [1],
    "max_payload_bytes": 65536,
    "max_result_bytes": 1048576,
    "progress": { "kind": "bounded_counter", "unit": "candidates" },
    "cancellation": "cooperative",
    "resume": "unit_boundary"
  }
}
```

An accepted response reports the negotiated identity, the computed digest, and
whether the queue is bound:

```json
{
  "version": 2,
  "result": "accepted",
  "payload": {
    "protocol_version": 2,
    "workload_family": "recoverme",
    "request_schema": 2,
    "result_schema": 1,
    "proof_schema": 1,
    "capability_digest": "d8dff1cc4f930ff252676f62f66b879c10f3b3507bd89ae3cde5276730c95db0",
    "capability_bound": true
  }
}
```

For a bound queue, the admission lasts for at least 60 seconds and for twice
the queue lease duration when that is longer. Successful worker activity keeps
a live admission active. A failed handshake revokes an earlier admission. A
new handshake is required after expiry or a worker credential change.

An unbound queue accepts any capability document that supports worker protocol
version 2 and the queue payload and retained-result limits. Existing unbound
queues still permit `register` and `claim` without a handshake.

`cloudeck-core` also exports the shared content-addressed `ArtifactRef` value
types. Protocol v2 does not add artifact fields to queue payloads, assignments,
or results.

### The envelope

Every action goes to `POST /v1/work` with the queue's worker token and this
envelope:

```json
{ "version": 2, "action": "<name>", "payload": { } }
```

Responses use the matching shape:

```json
{ "version": 2, "result": "<name>", "payload": { } }
```

`version` must be 2. The gateway reads it before it decodes the rest of the
envelope, so any other value returns `unsupported_version` even when the body
belongs to a protocol version this deployment cannot parse. Unknown fields are
rejected at every level.

### The loop

```
handshake ─▶ register ─▶ claim ──┬─▶ no assignment ─▶ heartbeat, wait, claim again
                                │
                                └─▶ assignment ─▶ renew … renew ─▶ complete
                                                         │
                                                         └────────▶ fail
```

The handshake step is required only for a capability-bound queue.

**register** announces the worker to the queue. `payload` holds `queue_id`,
`worker_id`, and `mutation_id`. It records the worker's first contact and its
latest observation time.

**claim** asks for the next eligible unit. `payload` holds `queue_id`,
`worker_id`, and `mutation_id`. The reply always has result `claimed`, with
`assignment` set to an assignment or to `null`.

Each assignment carries the queue's shared `workload_payload` and matching
`workload_payload_digest`. Every unit in the queue receives the same values.

```json
{
  "version": 2,
  "result": "claimed",
  "payload": {
    "mutation_id": "01912345-6789-7abc-8def-0123456789ad",
    "assignment": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "unit_id": "chunk-0",
      "workload_payload": { "campaign": "example" },
      "workload_payload_digest": "2f80f56b368b88ab532b351fd22f3a90ba41140344c7b68dd353c06bf9d7cf74",
      "payload": { "range": [0, 10] },
      "payload_digest": "1b1552f1c992ebc8787db19bc5ee934a6cee41b6138f860b6d0cfd81f121c27c",
      "progress_total": 10,
      "ordinal": 0,
      "lease_id": "9f2c1d7e4b8a05633e11c2d4a6f70981",
      "attempt": 1,
      "issued_at_unix_seconds": 1784999940,
      "expires_at_unix_seconds": 1785000000
    }
  }
}
```

`assignment: null` means no unit is available right now. Protocol v2 gives the
worker no way to tell an empty queue from a finished one, so check
`queue_summary` or `GET /v1/status` before deciding to stop.

Claim selection is deterministic: among pending units, the highest prior attempt
count first, then the lowest manifest ordinal. Work that already lost a lease is
retried before untried work. A claim returns no assignment when the queue is not
`active`, when the deadline has passed, when the queue is already at
`max_active_leases`, or when no unit is pending.

**renew** extends the lease and reports progress. `payload` holds `lease`,
`mutation_id`, and an optional `progress`.

```json
{
  "version": 2,
  "action": "renew",
  "payload": {
    "lease": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "unit_id": "chunk-0",
      "worker_id": "worker-a",
      "lease_id": "9f2c1d7e4b8a05633e11c2d4a6f70981"
    },
    "mutation_id": "01912345-6789-7abc-8def-0123456789ae",
    "progress": { "completed_units": 4, "total_units": 10, "rate": 1.5 }
  }
}
```

```json
{
  "version": 2,
  "result": "renewed",
  "payload": {
    "mutation_id": "01912345-6789-7abc-8def-0123456789ae",
    "expires_at_unix_seconds": 1785000060,
    "queue_cancelled": false
  }
}
```

Renew well before `expires_at_unix_seconds`. Progress must not move backwards
and `total_units` must match the unit's declared total; either violation returns
`progress_conflict`. Omit `progress` to extend the lease without changing the
recorded progress. When the reply carries `queue_cancelled: true`, the lease is
over: stop work and do not complete the unit.

**complete** accepts the one final result for the unit.

```json
{
  "version": 2,
  "action": "complete",
  "payload": {
    "lease": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "unit_id": "chunk-0",
      "worker_id": "worker-a",
      "lease_id": "9f2c1d7e4b8a05633e11c2d4a6f70981"
    },
    "mutation_id": "01912345-6789-7abc-8def-0123456789af",
    "result_digest": "80cfd8dcf25ffbfcfd7696107c6bded8d73e16537ae6a15f542e4846340a90dd",
    "result": {"matched":3}
  }
}
```

```json
{
  "version": 2,
  "result": "completed",
  "payload": {
    "mutation_id": "01912345-6789-7abc-8def-0123456789af",
    "result_digest": "80cfd8dcf25ffbfcfd7696107c6bded8d73e16537ae6a15f542e4846340a90dd",
    "already_accepted": false
  }
}
```

`result_digest` is required. `result` is optional and allowed only when the
queue policy retains bodies.

The digest is over the **exact bytes of the `result` value as they appear in
your request**, including whitespace and key order, not over a re-encoded form.
A mismatch returns `result_rejected`. This is why the example above writes the
result compactly: the formatting of the surrounding envelope is free, but the
bytes of the result value itself are not. Sending `{ "matched": 3 }` with the
digest of `{"matched":3}` is rejected.

```sh
printf '{"matched":3}' | shasum -a 256
# 80cfd8dcf25ffbfcfd7696107c6bded8d73e16537ae6a15f542e4846340a90dd
```

Those exact bytes are what CloudDeck retains, so a worker that serializes its
result once and hashes that same string never has to think about canonical
forms.

Completion is immutable. Repeating it returns `already_accepted: true` with the
stored digest. Completing the same unit with a different digest returns
`result_conflict`.

**fail** reports a typed failure for an active lease.

```json
{
  "version": 2,
  "action": "fail",
  "payload": {
    "lease": {
      "queue_id": "01912345-6789-7abc-8def-0123456789ab",
      "unit_id": "chunk-0",
      "worker_id": "worker-a",
      "lease_id": "9f2c1d7e4b8a05633e11c2d4a6f70981"
    },
    "mutation_id": "01912345-6789-7abc-8def-0123456789b0",
    "category": "handler_failed",
    "reason": "decoder returned exit code 3"
  }
}
```

```json
{
  "version": 2,
  "result": "failed",
  "payload": {
    "mutation_id": "01912345-6789-7abc-8def-0123456789b0",
    "unit_state": "pending"
  }
}
```

`unit_state` tells the worker what happened to the unit: `pending` means the
retry policy gave it another attempt, `failed` means it is terminal, and
`cancelled` means the queue was being cancelled.

Categories and their retry behavior:

| Category | Retried when |
| --- | --- |
| `worker_unavailable` | `retry_worker_failures` is true |
| `handler_failed` | `retry_worker_failures` is true |
| `deadline_exceeded` | `retry_deadline_exceeded` is true |
| `invalid_payload` | never |
| `invalid_result` | never |
| `application_rejected` | never |

A retry also needs the queue to be `active`, the attempt number to be below
`max_attempts`, and the queue deadline to be in the future.

**heartbeat** records liveness while the worker holds no lease. `payload` holds
`queue_id`, `worker_id`, and `mutation_id`. Send it between claims so the worker
stays fresh in operator views.

**queue_summary** returns the aggregate view for the queue. `payload` holds
`queue_id` only.

### Lease semantics

A lease is fenced by its full identity: queue id, unit id, worker id, and an
unguessable 128-bit `lease_id`. Every active-lease mutation must carry all four.
A worker that lost its lease cannot change a unit another worker now owns; it
receives `lease_mismatch` or `lease_expired`.

A lease expires at `min(now + lease_duration_seconds, deadline_unix_seconds)`,
recomputed on each renewal, so a lease never outlives the queue deadline.

When a lease expires without an outcome, the object records
`worker_unavailable` with the reason `lease expired` and returns the unit to
`pending` while its attempt number is below `max_attempts`; otherwise the unit
fails terminally. Expiry recovery does not consult `retry_worker_failures`; that
flag governs failures a worker reports itself.

When the queue deadline passes, every pending unit fails with
`deadline_exceeded`, every active lease ends, and the queue moves to
`deadline_exceeded`.

### Idempotency rules for mutation IDs

- Every mutation id is a canonical lowercase UUIDv7 and is chosen by the caller.
- Use a **new** id for each logical mutation, and **reuse the same id** when you
  retry a delivery you are unsure about.
- A stored id is bound to its exact content: `renew` to the lease identity and
  progress, `complete` to the lease identity and result digest, `fail` to the
  lease identity, category, and reason, `cancel` to the queue, `requeue` to the
  ordered unit list, and `set_max_active_leases` to the requested limit. Reusing
  an id with different content, or for a different operation, returns
  `mutation_conflict`.
- `claim` is idempotent through its own id instead of a stored record: repeating
  a claim returns the same lease while that lease is still active, and returns
  `lease_expired` once it is not.
- Renewal replay records are kept for one hour, or for twice the queue's lease
  duration when that is longer, and are pruned during lease reaping. The longer
  window means a renewal stays replayable for as long as the lease it renewed
  can run. Retry within seconds; a renewal retried after the window is treated
  as a new renewal.
- `cancel`, `requeue`, `set_max_active_leases`, `complete`, and `fail` records
  are never pruned, so a delayed duplicate of any of them replays for the life
  of the queue.
- `register` and `heartbeat` only refresh the worker's latest observation, so
  repeating them is always safe.

### Worker telemetry and logs

A worker reports its hardware state and its recent log lines with
`publish_worker_observation`. An operator reads the retained log tail with
`worker_logs`. Both actions travel in the same protocol envelope on
`POST /v1/work`.

**publish_worker_observation** carries an optional telemetry sample, a bounded
batch of log lines, or both. Every field of the sample is optional, so a worker
without a GPU still sends a valid observation.

```json
{
  "version": 2,
  "action": "publish_worker_observation",
  "payload": {
    "queue_id": "01912345-6789-7abc-8def-0123456789ab",
    "worker_id": "worker-a",
    "mutation_id": "01912345-6789-7abc-8def-0123456789c1",
    "telemetry": {
      "gpu_name": "NVIDIA GeForce RTX 4090",
      "gpu_utilization_percent": 97,
      "gpu_temperature_celsius": 69,
      "gpu_memory_used_mib": 21800,
      "gpu_memory_total_mib": 24564,
      "provider_instance_id": "12345",
      "observed_at_unix_seconds": 1755000060
    },
    "logs": [
      {
        "sequence": 1755000061044,
        "stream": "stdout",
        "observed_at_unix_seconds": 1755000061,
        "text": "decoded chunk 4 of 32"
      }
    ]
  }
}
```

```json
{
  "version": 2,
  "result": "worker_observation_published",
  "payload": { "mutation_id": "01912345-6789-7abc-8def-0123456789c1" }
}
```

The worker must already be registered. An observation from an unknown worker is
rejected with `worker_not_registered`, so a push alone cannot materialize a
worker that never registered. A push also refreshes liveness exactly like a
heartbeat.

`sequence` is chosen by the worker and must strictly increase inside one batch
and across batches for the life of the worker identity. The service stores a
line under `(worker_id, sequence)` and ignores a repeat, so a worker that is
unsure whether its batch arrived resends the same batch without duplicating
lines. `stream` is `stdout`, `stderr`, or `system`. `text` must have no control
characters. An `observed_at_unix_seconds` ahead of the service clock is stored
as the service time, so a fast worker clock cannot stamp a future line.

Telemetry keeps only the latest sample per worker; it appears as `telemetry` in
`worker_summaries` and in the operator view of `GET /v1/status`.

**worker_logs** returns one ascending page of retained lines for one worker.

```json
{
  "version": 2,
  "action": "worker_logs",
  "payload": {
    "queue_id": "01912345-6789-7abc-8def-0123456789ab",
    "worker_id": "worker-a",
    "after_sequence": 0,
    "limit": 256
  }
}
```

```json
{
  "version": 2,
  "result": "worker_logs",
  "payload": {
    "queue_id": "01912345-6789-7abc-8def-0123456789ab",
    "worker_id": "worker-a",
    "lines": [
      {
        "sequence": 1755000061044,
        "stream": "stdout",
        "observed_at_unix_seconds": 1755000061,
        "text": "decoded chunk 4 of 32"
      }
    ],
    "next_after_sequence": null
  }
}
```

`next_after_sequence` is present only when the page is full. Pass it back as
`after_sequence` to read the next page. To follow a live worker, keep the
sequence of the last line you read and poll with it.

| Bound | Value |
| --- | --- |
| Log line | 1 to 1,024 bytes, no control characters |
| Log lines in one observation push | at most 64 |
| Log lines in one `worker_logs` page | 1 to 256 |
| Retained log lines per worker | the newest 1,000 |
| Telemetry samples per worker | the latest 1 |
| Retention after the queue is terminal | at least 24 hours |

The reference worker runtime samples GPU telemetry every 5 seconds and flushes
its log tail every 2 seconds. Telemetry and logs are durable queue state, not a
log service. Older lines fall out of the per-worker ring while the queue runs,
and the queue's telemetry and logs are deleted once it has been terminal for 24
hours. Export anything you need to keep before that window closes.

## Limits

| Bound | Value |
| --- | --- |
| Queue-creation request body | 8 MiB |
| Other HTTP request bodies | 2 MiB |
| Queue-catalog request body | 1 KiB |
| Capability handshake body | 16 KiB |
| Work units per queue | 1 to 1,000,000 |
| Shared workload payload and each unit payload | each is at most `max_payload_bytes`, which the queue sets between 1 byte and 1 MiB |
| Retained result body | at most `result_policy.max_bytes`, which the queue sets between 1 byte and 1 MiB |
| Failure reason | 1 to 1,024 bytes, no control characters |
| Unit ids and worker ids | 1 to 128 bytes, no control characters |
| Payload schema id | 1 to 128 bytes, no control characters |
| Progress unit label | 1 to 64 bytes, no control characters |
| Lease duration | 5 to 86,400 seconds |
| Retry attempts | 1 to 1,000 |
| Simultaneous active leases per queue | 1 to 100,000 |
| Unit ids in one requeue | 1 to 10,000, no duplicates |
| Events in one unit inspection | 1 to 256 |
| Units in one summary page | 1 to 256 |
| Bearer tokens and worker credentials | 32 to 256 visible ASCII bytes |
| Renewal replay retention | the longer of 1 hour and 2 × the queue's lease duration |
| Worker freshness window | 2 × the queue's lease duration |
| Capability admission | the longer of 60 seconds and 2 × the queue's lease duration |

Queue ids and mutation ids are canonical lowercase UUIDv7 values. Digests are 64
lowercase hexadecimal digits; lease ids are 32.

`worker_summaries` returns every registered worker in one response. Protocol v2
has no pagination for that view, so the response grows with the number of
workers that ever contacted the queue.

Worker telemetry and log bounds are in "Worker telemetry and logs" above.

## Errors

Routes outside the work protocol answer with a flat error:

```json
{ "error": "unauthorized", "message": "status needs an operator or worker token" }
```

`POST /v1/work` answers inside the protocol envelope. The handshake route uses
the same error payload inside its handshake envelope:

```json
{
  "version": 2,
  "result": "error",
  "payload": { "code": "lease_expired", "message": "lease is no longer active", "retryable": false }
}
```

| Code | Status | Meaning |
| --- | --- | --- |
| `invalid_request` | 400 | the body does not follow the schema, or a bound was violated |
| `unsupported_version` | 400 | `version` is not 2 |
| `result_rejected` | 400 | the result body violates the queue policy or its digest |
| `unauthorized` | 401 | no credential proved authority for this action |
| `forbidden` | 403 | a bound worker has no live capability admission |
| `queue_not_found` | 404 | no queue exists for this id, and the caller holds an operator credential |
| `worker_not_registered` | 404 | an observation push named a worker that never registered |
| `capability_mismatch` | 409 | the worker capability document has another canonical digest |
| `capability_unsupported` | 409 | the worker does not support the required identity or size limits |
| `queue_closed` | 409 | the queue no longer accepts this change |
| `lease_mismatch` | 409 | the lease identity does not match durable state |
| `lease_expired` | 409 | the lease ended before the mutation arrived |
| `progress_conflict` | 409 | progress moved backwards or changed its total |
| `mutation_conflict` | 409 | a mutation id was reused with different content |
| `result_conflict` | 409 | the unit already accepted a different result digest |
| `unit_not_requeueable` | 409 | a selected unit is not an eligible failure |
| `request_too_large` | 413 | the request body exceeds its route limit: 8 MiB for queue creation and 2 MiB for other general requests |
| `internal` | 500 | the service failed internally |
| `state_unavailable` | 503 | durable storage or the deployment configuration was unavailable; safe to retry |

`retryable` is true only for `state_unavailable`. Every other code describes a
condition that the same request will hit again.

A worker credential is verified against the queue's own stored verifier, so a
queue that does not exist and a credential that does not match are the same
answer: `unauthorized`. Only an operator credential distinguishes them and gets
`queue_not_found`. Without that rule an unauthenticated caller could learn which
queue ids exist by watching for 404 instead of 401.

`worker_not_registered` answers `publish_worker_observation` alone. No other
action returns it.

Protocol v2 also defines `no_work_available`. CloudDeck does not return it. An
unavailable unit answers `claimed` with no assignment. A client must still
accept it and codes that a later service adds.

Error messages are sanitized. Storage and internal failures reach the Worker log
only; the caller receives the code alone.

## License

CloudDeck is licensed under the [Apache License, Version 2.0](LICENSE).
