# Managed worker pools

CloudDeck queues can use an existing external worker fleet or an optional managed worker pool. A
queue has one worker source for its full life. CloudDeck rejects any attempt to mix external and
managed worker authority in one queue.

## Choose a worker source

Use **external workers** when you already operate a fleet, need a provider that CloudDeck does not
support, or need provider settings that are not in a worker profile. Create the queue through
`POST /v1/queues` and give its queue token to the external workers.

Use a **managed pool** when CloudDeck must create, inspect, drain, terminate, and prove the absence
of the exact workers. Create the queue and pool together through `POST /v1/managed-queues`.

After either creation route succeeds, set an operator label through `PUT /v1/queues/{queue_id}`.
Use a deterministic label that identifies the product, operation, and worker role, such as
`Valibench · phase-control-smoke · server`. Queue creation registers the UUID automatically, but
it cannot infer this caller-owned context. The label is mutable catalog metadata and does not
change the queue request identity.

Choose one reuse policy:

| Policy | Use it when | Worker lifetime |
| --- | --- | --- |
| `single_lease` | Each unit needs a new isolated provider resource | CloudDeck drains the worker after its first accepted completion or failure, then refills the slot while work is pending |
| `queue_lifetime` | Startup cost is material and the workload can safely reset between units | CloudDeck reuses the worker until the queue is terminal or the operator cancels the pool |

Capacity is always explicit. CloudDeck does not infer worker count from pending work. The requested
capacity must not exceed the administrator-owned profile limit.

## Ownership

The queue Durable Object owns units, leases, retries, worker capability admission, and results. A
separate pool Durable Object owns provider worker lifecycle. Each managed-provider adapter has only
these four operations:

1. `ensure_worker`
2. `inspect_worker`
3. `terminate_worker`
4. `prove_absence`

The adapter does not know workload payloads, queue acceptance policy, or application topology.

## Security model

An administrator creates immutable worker profiles. A profile fixes:

- provider and runtime;
- image repository and exact SHA-256 manifest digest;
- command and arguments;
- region, CPU, memory, timeout, and network policy;
- optional EC2 `spot` settings;
- allowed provider secret names;
- capacity limit;
- required worker capability digest.

Before a provider launch, CloudDeck stores the exact queue, pool, worker, launch, profile, expiry,
and one-time bootstrap identities. It then signs those claims. The provider receives the signed
token through a provider-native secret. The worker exchanges it once for a worker-specific queue
credential. CloudDeck stores only credential verifiers. A consumed or expired bootstrap token is
rejected.

The Modal adapter uses a deterministic Sandbox name from the launch UUID. If create returns an
uncertain result, the adapter looks up only that name. It does not submit another Sandbox while the
first submission is uncertain.

The VM adapter uses the launch UUID as the EC2 client token and as part of the exact DigitalOcean
name and tags. A Spot launch reuses that same token for every candidate, including on-demand
fallback. Recovery is one describe by that shared token; an uncertain result does not submit a
second instance. It records each accepted provider resource and each exact per-run Tailscale
device. Termination deletes only that resource and device. Absence proof checks both identities.

The Vast.ai adapter uses the exact instance label `cloudeck-<launch_uuid>`. It fences the launch in
its local store before the create call. If create returns an uncertain result, the adapter does one
exact label lookup. It does not create a second instance while the first result is uncertain. A
delete acknowledgement is not absence evidence. Absence proof checks the exact instance id, and,
for a launch that never received an id, one exact label lookup that finds no instance.

## Configure managed pools

CloudDeck needs the bootstrap and public URL bindings plus the bindings for each enabled adapter:

```sh
openssl rand -hex 32 | npx wrangler secret put CLOUDECK_BOOTSTRAP_SIGNING_KEY
npx wrangler secret put CLOUDECK_MODAL_PROVIDER_URL
openssl rand -hex 32 | npx wrangler secret put CLOUDECK_MODAL_PROVIDER_TOKEN
npx wrangler secret put CLOUDECK_VM_PROVIDER_URL
openssl rand -hex 32 | npx wrangler secret put CLOUDECK_VM_PROVIDER_TOKEN
npx wrangler secret put CLOUDECK_VAST_PROVIDER_URL
openssl rand -hex 32 | npx wrangler secret put CLOUDECK_VAST_PROVIDER_TOKEN
npx wrangler secret put CLOUDECK_PUBLIC_URL
```

`CLOUDECK_PUBLIC_URL` is the public HTTPS base URL of the CloudDeck Worker.
`CLOUDECK_MODAL_PROVIDER_URL` is the HTTPS URL produced by the Modal adapter deployment. The same
`CLOUDECK_MODAL_PROVIDER_TOKEN` value must be in the CloudDeck deployment and the Modal secret named
by `CLOUDECK_MODAL_ADAPTER_TOKEN_SECRET`.

Deploy the adapter from `providers/modal`:

```sh
cd providers/modal
uv sync --group dev
modal deploy -m 'cloudeck_modal_provider.deploy::APP'
```

The adapter uses Modal V2 Sandboxes so that exact named recovery and private IPv6 use the same
provider identity. The profile selects `sandbox` or `vm_sandbox`.

The VM adapter is in `providers/vm`. Its README lists the AWS, DigitalOcean, Tailscale, image, and
secret requirements. The adapter host must be a stable tailnet member because it performs one
bounded readiness probe through the private overlay. Per-run devices use the
`tag:cloudeck-managed` tag. The adapter requests ephemeral, non-reusable keys, logs out after the
worker exits, deletes the exact recorded device during termination, and proves that its exact
hostname and tag are absent before CloudDeck accepts teardown.

Deploy the CloudDeck Worker before the VM adapter daemon. `InspectWorkerResponse` denies unknown
fields, so an older Worker rejects an inspect body that includes `interruption`. Register a Spot
profile only after both are current: an older daemon rejects `spot` on `ensure_worker`.

The Vast.ai adapter is in `providers/vast`. Its README lists the Vast account, image, and secret
requirements. `CLOUDECK_VAST_PROVIDER_URL` is the HTTPS URL of that daemon. The same
`CLOUDECK_VAST_PROVIDER_TOKEN` value must be in the CloudDeck deployment and in the daemon
environment variable `CLOUDECK_VAST_ADAPTER_TOKEN`. The daemon also needs `VAST_API_KEY`, a Vast key
that can search offers and create, show, and destroy instances. That key is not the read-only key
that the dashboard uses. Optional daemon settings are `CLOUDECK_VAST_STATE_PATH` (default
`/var/lib/cloudeck-vast-provider/state.sqlite3`), `CLOUDECK_VAST_LISTEN_ADDR` (default
`127.0.0.1:8789`), `CLOUDECK_VAST_OFFER_CANDIDATES` (default `5`), and `VAST_API_URL` (default
`https://console.vast.ai`). The daemon reads every credential from its process environment only. No
credential enters a request, its store, a response, or a log.

Vast throttles each endpoint and needs a few seconds between calls. The adapter answers HTTP 429 in
that case, and CloudDeck retries.

Deploy the CloudDeck Worker before the Vast.ai adapter daemon. Register a `vast_ai` profile only
after both are current: an older Worker rejects the unknown provider tag.

## Create an immutable profile

The administrator sends the profile JSON. Mutable image tags are not part of the identity. The
`digest` field is 64 lowercase hexadecimal characters without the `sha256:` prefix.

```sh
curl --fail-with-body \
  -H "Authorization: Bearer $CLOUDECK_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data @worker-profile.json \
  "$CLOUDECK_API_BASE_URL/v1/worker-profiles"
```

Example `worker-profile.json`:

```json
{
  "profile_id": "modal-valibench-cpu",
  "provider": {
    "provider": "modal",
    "app_name": "cloudeck-managed-workers",
    "runtime": "sandbox",
    "region": "us-east"
  },
  "image": {
    "repository": "ghcr.io/example/worker",
    "digest": "1111111111111111111111111111111111111111111111111111111111111111"
  },
  "command": ["/usr/local/bin/worker"],
  "cpu_millis": 2000,
  "memory_mib": 4096,
  "timeout_seconds": 21600,
  "network": "egress",
  "registry_auth_secret": "worker-registry-credentials",
  "allowed_secrets": ["worker-r2-credentials"],
  "capacity_limit": 16,
  "capability_digest": "2222222222222222222222222222222222222222222222222222222222222222"
}
```

`registry_auth_secret` is optional. For Modal, the named secret must contain
`REGISTRY_USERNAME` and `REGISTRY_PASSWORD`. CloudDeck gives this secret only to the image pull.
It does not inject the registry credentials into the worker. Public images use `null`.

An `aws_ec2` provider may include an optional `spot` object. Omit it for on-demand. Adding or
changing it changes `profile_digest`.

```json
{
  "provider": {
    "provider": "aws_ec2",
    "region": "us-east-1",
    "subnet": "subnet-0123456789abcdef0",
    "security_groups": ["sg-0123456789abcdef0"],
    "instance_type": "c7g.xlarge",
    "ami": "ami-0123456789abcdef0",
    "instance_profile": "cloudeck-workers",
    "spot": {
      "additional_instance_types": ["m7g.xlarge"],
      "fallback": "on_demand"
    }
  }
}
```

`additional_instance_types` is an ordered list of at most seven other instance types. None may
repeat the primary type or each other. `fallback` is `spot_only` or `on_demand`. The adapter
tries the primary type as one-time Spot, then each extra type as Spot, then the primary type
on-demand when `fallback` is `on_demand`.

### Vast.ai profiles

A `vast_ai` provider selects a rented GPU host by filter, not by a fixed machine identity.
Treat the selected host and the Vast instance-creation path as untrusted. A
verified or datacenter offer is preferred, but it does not protect secrets from
the provider or machine operator.

Vast profiles must keep `allowed_secrets` empty. Never provide a Vast worker
with a GitHub credential, source-control key, cloud credential, package
publisher credential, registry push credential, reusable CloudDeck credential,
or secret workload input. The managed protocol's launch-specific, one-time
bootstrap token is the only nonregistry secret permitted by this profile.

Do not add Cloudflare R2 access keys to a Vast profile. For an exact object
transfer whose content is safe for the provider to inspect, use an
object-specific presigned URL that expires within 24 hours. Other managed
worker profiles that need multiple R2 operations must use a bucket- and
run-prefix-scoped temporary credential with no more than 24 hours remaining.
The profile must bind its access key, secret key, session token, and absolute
Unix expiry. A reusable parent R2 credential is not a worker secret.

```json
{
  "profile_id": "vast-recoverme-4090",
  "provider": {
    "provider": "vast_ai",
    "gpu_name": "RTX_4090",
    "num_gpus": 1,
    "min_reliability_percent": 95,
    "max_hourly_price_cents": 60,
    "disk_gb": 40,
    "min_cuda": "12.8",
    "geolocations": ["US", "CA"],
    "verified_only": true
  },
  "image": {
    "repository": "registry.example.com/recoverme-cloudeck-worker",
    "digest": "4444444444444444444444444444444444444444444444444444444444444444"
  },
  "command": ["run"],
  "cpu_millis": 4000,
  "memory_mib": 16384,
  "timeout_seconds": 21600,
  "network": "egress",
  "registry_auth_secret": "registry_pull",
  "allowed_secrets": [],
  "capacity_limit": 4,
  "capability_digest": "5555555555555555555555555555555555555555555555555555555555555555"
}
```

`min_cuda` and `geolocations` are optional. `geolocations` are ISO 3166-1 alpha-2 country codes. An
empty list accepts any country.

`cpu_millis` and `memory_mib` are minimum host requirements. The adapter uses them as offer filters
on `cpu_cores_effective` and `cpu_ram`. They are not container limits.

The adapter searches on-demand offers, sorted by hourly price, that match the profile. It tries up
to `CLOUDECK_VAST_OFFER_CANDIDATES` offers. If it can rent none of them, it answers HTTP 503 with
`capacity_unavailable`, and CloudDeck retries.

For `registry_auth_secret`, the named binding is resolved in the adapter
process from `CLOUDECK_SECRET_<binding>`. Its value is `username:password`.
Put private Vast images in a dedicated registry account, group, or project
that contains only Vast worker images. Use a short-lived pull-only identity for
one image repository or worker class. The identity must not push, replace,
delete, administer, or access source code. The adapter gives the value to Vast
only as the create-time image login. The provider can still capture it and can
copy any image that it can pull, so treat the identity as exposed after
launch. Publish with a separate trusted-builder identity, sign the digest, and
deploy by digest. Public images are optional and set this field to `null`. Do
not use GHCR with a GitHub PAT or OAuth token.

Each binding in `allowed_secrets` is resolved from `CLOUDECK_SECRET_<binding>` and given to the
container as an environment variable with the binding name, as for the VM adapter. This mechanism
is not permitted for a Vast profile. Keep `allowed_secrets` empty.

The container runs the image ENTRYPOINT with `command` as its arguments. It receives
`CLOUDECK_BOOTSTRAP_URL`, `CLOUDECK_BOOTSTRAP_TOKEN`, `CLOUDECK_WORK_QUEUE_ID`, and
`CLOUDECK_WORKER_ID`.

A `vast_ai` profile must use `network: "egress"`. Vast.ai cannot host a managed service worker, so
the pool `service` field must be `null`.

Vast.ai enforces no maximum lifetime. The adapter enforces `timeout_seconds` itself with a periodic
reaper that destroys each past-deadline instance that it launched. CloudDeck still proves absence
after that.

Vast.ai reports no exit code. A worker whose instance is `exited`, `stopped`, `frozen`, `unknown`,
or `offline` is observed as `exited`. A destroyed instance is observed as `absent`.

Creating the same profile again is idempotent. Reusing its `profile_id` with other content returns
`profile_conflict`. The response contains `profile_digest`; use that exact value in the pool
request.

Operators can inspect profiles:

```sh
cloudeck profile list
cloudeck profile show modal-valibench-cpu
```

## Create a managed queue

Use the normal typed `request` and ordered `units` fields. Replace `worker_token` with a `pool`
field:

```json
{
  "request": { "queue_id": "01912345-6789-7abc-8def-0123456789ab" },
  "units": [],
  "pool": {
    "pool_id": "01912345-6789-7abc-8def-0123456789ac",
    "queue_id": "01912345-6789-7abc-8def-0123456789ab",
    "profile_id": "modal-valibench-cpu",
    "profile_digest": "3333333333333333333333333333333333333333333333333333333333333333",
    "capacity": 4,
    "reuse": "queue_lifetime",
    "service": null
  }
}
```

The short `request` and empty `units` values above show only composition. They are not a valid
queue. Supply the complete queue request and its nonempty, digest-bound unit manifest, exactly as
for an external queue.

Submit the complete document:

```sh
curl --fail-with-body \
  -H "Authorization: Bearer $CLOUDECK_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data @managed-queue.json \
  "$CLOUDECK_API_BASE_URL/v1/managed-queues"
```

CloudDeck initializes the queue before it initializes the pool. Pool initialization records every
worker and launch identity before it arms provider reconciliation. Retrying the same request is
safe. Changing the queue, pool, profile digest, capacity, or reuse policy under the same identity
returns a conflict.

## Choose command workers or service workers

Most queues use command workers. Set `service` to `null` or omit it. The worker claims units and
returns results through the normal lease protocol. After authentication, a command worker that
holds no active lease for five continuous minutes can no longer claim work. CloudDeck stores this
claim fence before it starts provider termination. The same rule applies while the queue is paused.

CloudDeck replaces an idle worker only when claims are open, work is pending, and the queue has
unused active-lease capacity. It permits one replacement generation. If that replacement also
stays idle for five minutes while the same demand is eligible, CloudDeck records a terminal pool
failure and drains the pool. It does not replace an idle worker while claims are paused or when no
work can receive a lease.

Use a service worker when one managed worker must expose a private endpoint to other managed
workers. For example, a benchmark can start a server pool first, wait for its ready endpoint, and
then start a client pool. The pool request owns the transport and readiness deadline:

```json
{
  "service": {
    "protocol": "http",
    "port": 8080,
    "readiness": {
      "kind": "http",
      "path": "/ready",
      "expected_status": 200,
      "deadline_seconds": 120
    }
  }
}
```

TCP services use `"protocol": "tcp"` and a readiness object with `"kind": "tcp"` and
`"deadline_seconds"`. A Modal service profile uses `egress_private_ipv6`; CloudDeck accepts only a
canonical private IPv6 endpoint from that adapter. An AWS or DigitalOcean VM service profile uses
`egress_private_overlay`; CloudDeck accepts only an IP endpoint that also contains the exact
Tailscale device ID and launch ID. A `vast_ai` profile uses `egress` only and cannot host a service;
a pool that uses such a profile must set `service` to `null`. CloudDeck publishes an endpoint only
after the provider probe and the requested semantic check pass. The endpoint is immutable for that
worker launch.

A managed service profile has a hard maximum lifetime of 12 hours. CloudDeck rejects new service
pools whose profile timeout is longer. A pool created by an older release with a longer service
timeout enters drain on its next reconciliation. Command profiles can still use the general
seven-day provider-timeout limit, but the five-minute no-lease rule normally stops an unused
command worker much earlier.

Managed pools do not define application barriers. The application owns facts such as server
initialization, client release, measurement start, drain completion, and result acceptance.
CloudDeck owns the worker and endpoint lifecycle around those facts.

## Operate and recover a pool

```sh
cloudeck pool status 01912345-6789-7abc-8def-0123456789ac
cloudeck pool cancel 01912345-6789-7abc-8def-0123456789ac --yes
```

Worker states are `requested`, `launching`, `active`, `draining`, `terminating`, `absent`, and
`failed`. `absent` always contains provider evidence. CloudDeck revokes the worker credential only
after it proves provider absence. For replacement generations, `retired_worker_count` and
`retired_absence_digest` retain an ordered commitment to the earlier identities and proofs.
`exact_absence_proved` becomes true only when all current slots are absent; every retired generation
already had exact absence evidence. `last_failure` retains the most recent classified provider or
readiness failure even while CloudDeck drains and proves absence. `interrupted_worker_count` is
the number of workers whose inspect evidence included `interruption: capacity_reclaimed`.

When inspect reports `state: absent` with `interruption: capacity_reclaimed` (EC2
`Server.SpotInstanceTermination`), CloudDeck stores `last_failure` with code `worker_interrupted`
and increments `interrupted_worker_count` once for that worker. The slot drains, proves absence,
and can be refilled with a new launch identity while work is pending. The interruption field is
omitted when the provider did not attribute a reclaim.

CloudDeck keeps reconciliation intent in durable state. A Worker restart, alarm replay, HTTP
timeout, or uncertain provider response does not create a new launch identity. The next alarm
inspects or recovers the same identity.

If a provider operation stays uncertain, the pool stays nonterminal and retries reconciliation.
Do not bypass it with a manual replacement resource. Cancel the pool if the queue must stop. Treat
the pool as complete only after `exact_absence_proved` is true.

CloudDeck retries network uncertainty, HTTP 408, HTTP 425, HTTP 429, and provider 5xx responses.
The VM adapter returns HTTP 503 with `capacity_unavailable` when every Spot candidate, and the
optional on-demand fallback, fails on EC2 capacity. CloudDeck retries that status as a provider
5xx response. After that definite exhaustion the adapter resets the launch fence so the next
`ensure_worker` can submit again. The Vast.ai adapter returns the same status and code when it can
rent none of the offers that match the profile. CloudDeck treats authority rejection, identity
conflict, and invalid provider responses as terminal provider failures. A service that does not
become ready before its requested readiness deadline is also terminal. A terminal pool failure
drains every accepted provider resource before absence can be proved.

## Cost and isolation

- `capacity` is the upper bound on simultaneous provider workers for this pool.
- `single_lease` creates more provider resources and gives stronger per-unit isolation.
- `queue_lifetime` reduces startup cost but requires the worker process to clean its own temporary
  state between leases.
- An authenticated command worker gets a durable claim fence after five minutes with no active
  lease, including when the queue is paused.
- Eligible demand permits one idle replacement. A second idle generation drains the pool.
- Managed services have a hard 12-hour profile timeout.
- A pool drains automatically when its queue becomes terminal.
- Operator cancellation drains the pool even if the queue is still active.
- Provider timeout is a final safety bound. Command profiles allow at most seven days. Service
  profiles allow at most 12 hours. Set the timeout after the queue deadline with enough teardown
  time.
- CloudDeck does not autoscale from queue demand. Change capacity by creating a new pool request
  with a new pool identity.

CloudDeck proves provider absence. The workload still owns semantic cleanup of external systems
that it creates, such as object-store staging keys or application databases.
