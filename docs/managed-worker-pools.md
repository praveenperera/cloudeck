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

## Configure managed pools

CloudDeck needs the bootstrap and public URL bindings plus the bindings for each enabled adapter:

```sh
openssl rand -hex 32 | npx wrangler secret put CLOUDECK_BOOTSTRAP_SIGNING_KEY
npx wrangler secret put CLOUDECK_MODAL_PROVIDER_URL
openssl rand -hex 32 | npx wrangler secret put CLOUDECK_MODAL_PROVIDER_TOKEN
npx wrangler secret put CLOUDECK_VM_PROVIDER_URL
openssl rand -hex 32 | npx wrangler secret put CLOUDECK_VM_PROVIDER_TOKEN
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
returns results through the normal lease protocol.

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
Tailscale device ID and launch ID. CloudDeck publishes an endpoint only after the provider probe
and the requested semantic check pass. The endpoint is immutable for that worker launch.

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
`ensure_worker` can submit again. CloudDeck treats authority rejection, identity conflict, and
invalid provider responses as terminal provider failures. A service that does not become ready
before its requested readiness deadline is also terminal. A terminal pool failure drains every
accepted provider resource before absence can be proved.

## Cost and isolation

- `capacity` is the upper bound on simultaneous provider workers for this pool.
- `single_lease` creates more provider resources and gives stronger per-unit isolation.
- `queue_lifetime` reduces startup cost but requires the worker process to clean its own temporary
  state between leases.
- A pool drains automatically when its queue becomes terminal.
- Operator cancellation drains the pool even if the queue is still active.
- Provider timeout is a final safety bound. Set it after the queue deadline with enough teardown
  time.
- CloudDeck does not autoscale from queue demand. Change capacity by creating a new pool request
  with a new pool identity.

CloudDeck proves provider absence. The workload still owns semantic cleanup of external systems
that it creates, such as object-store staging keys or application databases.
