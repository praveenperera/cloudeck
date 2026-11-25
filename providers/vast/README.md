# CloudDeck Vast.ai provider adapter

This crate builds the standalone adapter service for Vast.ai on-demand GPU instances. It searches
offers, creates one instance per launch identity, and enforces the profile lifetime itself, because
Vast.ai accepts no maximum duration at creation.

> [!WARNING]
> Treat every Vast.ai host and the instance-creation path as untrusted. Never
> send a GitHub credential, SSH or GPG key, cloud credential, package publisher
> credential, registry push credential, or reusable CloudDeck credential to a
> Vast instance. Put private worker images in a dedicated registry that
> contains only Vast images. Give Vast one short-lived, pull-only credential
> and deploy by signed digest. Public images are optional. Do not use GHCR with
> a GitHub token.

The adapter exposes the four authenticated `cloudeck-core` provider routes:

| Route | Operation |
| --- | --- |
| `POST /v1/ensure_worker` | Create one instance or recover the exact launch |
| `POST /v1/inspect_worker` | Make one non-blocking exact provider observation |
| `POST /v1/terminate_worker` | Request destruction of one exact instance id |
| `POST /v1/prove_absence` | Prove that the exact launch owns no instance |

`GET /healthz` returns `204` and does not require the adapter token. Every other route requires
`Authorization: Bearer $CLOUDECK_VAST_ADAPTER_TOKEN`, compared in constant time. Request bodies are
limited to 64 KiB. An error body is `{"error": "<code>"}`:

| Condition | Status | Code |
| --- | --- | --- |
| Missing or wrong bearer token | 401 | `unauthorized` |
| Profile is not Vast.ai, network is not `egress`, or a secret binding is unusable | 400 | `invalid_request` |
| One launch label matches more than one instance, a launch identity is reused with different content, or a target id disagrees with durable state | 409 | `conflict` |
| A creation may have been accepted | 425 | `submission_uncertain` |
| The launch was already proved absent | 409 | `launch_already_absent` |
| The instance is still present | 409 | `resource_still_present` |
| No offer matched, or every candidate offer was taken | 503 | `capacity_unavailable` |
| Vast.ai rate limited the call | 429 | `provider_rate_limited` |
| Any other Vast.ai failure | 502 | `provider_error` |
| Durable state failure | 500 | `state_error` |

## Build and run

```sh
cargo test -p cloudeck-vast-provider --all-targets
cargo run -p cloudeck-vast-provider --release
```

Required environment variables:

```sh
export CLOUDECK_VAST_ADAPTER_TOKEN='a-long-random-service-token'
export VAST_API_KEY='...'
```

Optional settings and their defaults:

```sh
export VAST_API_URL='https://console.vast.ai'   # https only
export CLOUDECK_VAST_STATE_PATH=/var/lib/cloudeck-vast-provider/state.sqlite3
export CLOUDECK_VAST_LISTEN_ADDR=127.0.0.1:8789
export CLOUDECK_VAST_OFFER_CANDIDATES=5   # 1 to 25
```

`VAST_API_KEY` is read only by the HTTP client. It is never part of a request, a SQLite row, a
response, an error message, or a debug representation.

## Core wire mapping

The service accepts `cloudeck_core::{EnsureWorkerRequest, InspectWorkerRequest,
TerminateWorkerRequest, ProveAbsenceRequest}` JSON directly. It exposes no second worker protocol.

The `vast_ai` provider profile maps onto one `POST /api/v0/bundles/` offer search:

| Profile field | Offer filter | Unit |
| --- | --- | --- |
| `gpu_name` | `gpu_name` `eq` | Vast.ai search form, such as `RTX_4090` |
| `num_gpus` | `num_gpus` `eq` | count |
| `min_reliability_percent` | `reliability` `gte` | fraction, percent / 100 |
| `max_hourly_price_cents` | `dph_total` `lte` | dollars per hour, cents / 100 |
| `min_cuda` | `cuda_max_good` `gte` | decimal, such as `12.8` |
| `disk_gb` | `disk_space` `gte` and `allocated_storage` | GB |
| `geolocations` | `geolocation` `in` | ISO 3166-1 alpha-2 |
| `verified_only` | `verified` `eq` when true | — |
| `profile.memory_mib` | `cpu_ram` `gte` | MB |
| `profile.cpu_millis` | `cpu_cores_effective` `gte` | cores, rounded up |

Every search adds `rentable eq true`, `rented eq false`, `external eq false`,
`order [["dph_total","asc"]]`, and `type "on-demand"`. `verified`, `geolocation`, and
`cuda_max_good` are omitted when the profile does not set them, because sending them would narrow
the search instead of widening it.

Creation sends `runtype: "args"`, so the image entrypoint stays and `profile.command` is appended.
`cancel_unavail: true` makes a failed placement answer HTTP 410 instead of leaving a stopped,
billed contract. The image reference is always `{repository}@sha256:{digest}`.

## Secret and registry contract

The adapter can resolve each `allowed_secrets` binding from
`CLOUDECK_SECRET_<binding>` and inject it into the container. Do not use this
feature with Vast.ai. Every Vast profile must set `allowed_secrets` to an empty
list. The four adapter-owned values `CLOUDECK_BOOTSTRAP_URL`,
`CLOUDECK_BOOTSTRAP_TOKEN`, `CLOUDECK_WORK_QUEUE_ID`, and
`CLOUDECK_WORKER_ID` carry only the launch-specific bootstrap protocol. The
bootstrap token is one-time and queue-scoped. It is the only nonregistry secret
that the managed protocol sends to the worker.

`registry_auth_secret` uses the same environment naming and must contain `username:password`. Both
parts must be non-empty ASCII graphic text without `'`, `"`, `` ` ``, `\`, or `$`, because the Vast.ai
host splits `image_login` into argv. The adapter turns it into the Vast.ai create-time
`image_login` value `-u USER -p PASSWORD REGISTRY_HOST`, where the host is the first path segment
of the repository when that segment contains a dot or a colon or is `localhost`, and `docker.io`
otherwise. For `registry.example.com/acme/worker` the value is
`-u USER -p PASSWORD registry.example.com`. The registry credential
authenticates the image pull only. It never reaches the worker environment.

The provider can still capture the create-time registry credential. Use a
registry account, group, or project that contains only Vast worker images. Use
`registry_auth_secret` only for a dedicated pull-only identity that can read
one image repository or worker class and cannot push, replace, delete,
administer, or access source code. Give it a short expiry and assume it is
exposed after launch. The provider can copy any image that the identity can
pull. A public image must set this field to `null`. Do not pass a GitHub PAT or
OAuth token through this field.

Every secret is resolved before the launch is reserved, so a missing binding rejects the request
before any Vast.ai call. Secret values never enter SQLite, logs, error messages, or `Debug` output:
`CreateInstanceRequest` and `VastHttpClient` both redact them.

## Identity and recovery rules

- The launch label is exactly `cloudeck-{launch_uuid}`, and it is the only recovery identity. Vast.ai
  has no idempotency key. Every listing row is re-checked against the exact label locally, so a
  listing that ignored or widened `select_filters` can never make a foreign instance look like this
  launch.
- The adapter stores a full SHA-256 digest of the exact typed ensure request, including its one-time
  bootstrap token, before the first Vast.ai call. Reusing a launch identity with different content is
  rejected. The digest itself discloses nothing.
- A creation is fenced in SQLite before the `PUT`. Raising that fence is strict: a launch that is
  already fenced cannot be fenced again, so two processes sharing one state file cannot both create.
  When the result is uncertain, a transport failure, a timeout, a 5xx, or a 200 whose body does not
  yield an instance id, the fence stays raised and the call answers 425. The next `ensure_worker`
  lists by the exact label: one match is adopted with `created: false`, zero stays 425, and more than
  one is a conflict. The adapter never submits a second instance while the first result is unknown.
- An offer that answers 404 or 410 is gone. The adapter tries the next candidate under the same fence
  and stops after `CLOUDECK_VAST_OFFER_CANDIDATES` offers. When every candidate is taken, or the
  search returns nothing, the fence resets so a later ensure can search and create again.
- `inspect_worker` never mutates Vast.ai. With an exact id it maps `null`, `created`, `loading`, and
  `running` to `active` and every other status, including `exited`, `stopped`, `frozen`, `unknown`,
  and `offline`, to `exited`. Without an id it reports the single labelled instance, or absence.
  Vast.ai reports no entrypoint exit code and no provider-private endpoint, so `exit_code`,
  `service_endpoint`, and `interruption` are always null. An `inspect_worker` body that carries a
  `service` readiness contract is rejected.
- A `DELETE` that answers 404 is an acknowledged termination.

## Absence proof

Absence is proved from `GET /api/v0/instances/{id}/?owner=me` answering `{"instances": null}`, which
is the provider's absence signal. A 404 on that call is also read as absence, which is not the
documented answer but is safer than never terminating the launch. When no id was ever recorded,
absence is proved from an empty exact-label listing instead. Any observed instance answers 409
`resource_still_present`.

Two rules keep an empty listing from proving too much:

- A listing page is bounded at 25 rows. A page that is full, or that carries a `next_token`, is
  reported as 502 `provider_error` rather than read as a short answer.
- A launch whose creation was fenced but whose result was uncertain answers 425
  `submission_uncertain` for the first 120 seconds after the fence was raised. The contract may
  exist and simply not be listed yet, and absence is terminal, so it waits out that window.

A `provider_resource_id` in the request that disagrees with the recorded one answers 409 `conflict`
before any provider call, on both `inspect_worker` and `prove_absence`.

The proof carries a SHA-256 `evidence_digest` over the canonical observation
`{"launch_id":…,"instance_id":…,"label":…,"observed":"absent"}`. A delete acknowledgement is not
absence proof: call `prove_absence` after termination.

## Adapter-enforced lifetime

Vast.ai has no maximum-duration or TTL field at creation, so the adapter enforces `timeout_seconds`
itself.

The deadline is `reserved_at + timeout_seconds`, fixed when the launch identity is first reserved
and before any provider call. It never moves, so replaying a launch cannot extend the lifetime the
profile asked for, and a launch that never reaches an accepted identity still expires.

A background pass every 60 seconds handles at most 16 expired launches:

- an accepted launch has its recorded instance destroyed;
- a fenced launch with no recorded instance has every exact-label match destroyed, which covers the
  contract an uncertain creation may have left running;
- after a destroy acknowledgement, the reaper checks the exact id or exact label again;
- only a missing instance is a successful reap, and each launch is reaped exactly once;
- one launch that cannot be destroyed does not stop the pass; it stays unreaped and the next pass
  retries it.

`inspect_worker` also records the identity of a fenced launch when the exact-label listing finds
one, so the reaper stops depending on the label. That is a local write; inspect never mutates
Vast.ai.

The reaper never commits absence: only `prove_absence` may do that, so the control plane still
observes and proves the terminal state.

## Rate limits

Vast.ai allows roughly one call every 2 to 3 seconds per endpoint and identity, and publishes no
limit and no `Retry-After` header. A 429 becomes 429 `provider_rate_limited` whether the body is
JSON or plain text; it is a definite failure, so the fence resets and the launch stays retryable.
Candidate creations for one launch are spaced 3 seconds apart. Every route makes at most one Vast.ai
observation per external lookup, and the adapter runs no polling loop, so a caller controls the rest
of the call rate through its own reconciliation interval.

## Deployment

`deployment/cloudeck-vast-provider.service` is a systemd unit template. It expects an environment
file owned by root with mode `0600`, a writable state directory, and a reverse proxy or private
network path in front of the authenticated adapter routes.

The service should run with a dedicated unprivileged account. Restrict outbound access to the
configured Vast.ai HTTPS endpoint where the deployment supports egress policy. The SQLite state file
holds launch identities, request digests, labels, instance ids, and deadlines only.
