# CloudDeck VM provider adapter

This crate builds the standalone adapter service for AWS EC2 and DigitalOcean Droplets. It also owns the
Tailscale device lifecycle used by managed workers.

The adapter exposes the four authenticated `cloudeck-core` provider routes:

| Route | Operation |
| --- | --- |
| `POST /v1/ensure_worker` | Create one worker or recover the exact launch |
| `POST /v1/inspect_worker` | Make one non-blocking exact provider observation |
| `POST /v1/terminate_worker` | Request deletion of one exact compute id and recorded device id |
| `POST /v1/prove_absence` | Prove exact compute and Tailscale absence |

`GET /healthz` returns `204` and does not require the adapter token.

## Build and run

Run its checks through the workspace or with its manifest path:

```sh
cargo test --manifest-path providers/vm/Cargo.toml
cargo run --manifest-path providers/vm/Cargo.toml --release
```

Required environment variables:

```sh
export CLOUDECK_VM_ADAPTER_TOKEN='a-long-random-service-token'
export TAILSCALE_TAILNET='example.ts.net'
# Use either the API key, or both OAuth variables below
export TAILSCALE_API_KEY='tskey-api-...'
export AWS_ACCESS_KEY_ID='...'
export AWS_SECRET_ACCESS_KEY='...'
export DIGITALOCEAN_TOKEN='dop_v1_...'
```

Optional settings:

```sh
export CLOUDECK_VM_MAX_MANAGED_DEVICES=64
export CLOUDECK_VM_TAILSCALE_AUTH_KEY_EXPIRY_SECONDS=600
export CLOUDECK_VM_STATE_PATH=/var/lib/cloudeck-vm-provider/state.sqlite3
export CLOUDECK_VM_LISTEN_ADDR=127.0.0.1:8788
export AWS_SESSION_TOKEN='...'
export AWS_EC2_ENDPOINT='https://ec2.us-east-1.amazonaws.com/'
export DIGITALOCEAN_API_URL='https://api.digitalocean.com/'
export TAILSCALE_API_URL='https://api.tailscale.com/'
# OAuth is preferred for long-lived deployments
export TAILSCALE_CLIENT_ID='...'
export TAILSCALE_CLIENT_SECRET='...'
```

Provider credentials are read only from environment variables. They are never part of a request,
SQLite row, response, error message, or debug representation.

## Core wire mapping

The public service accepts `cloudeck_core::{EnsureWorkerRequest, InspectWorkerRequest,
TerminateWorkerRequest, ProveAbsenceRequest}` JSON directly. It does not expose a second worker
lifecycle protocol. The adapter maps these exact provider profile fields:

- `aws_ec2` maps `region`, `subnet`, `security_groups`, `instance_type`, `ami`, and
  `instance_profile`
- `digital_ocean` maps `region`, `vpc`, `firewall`, `size`, and `image`
- `launch_id` is the CloudDeck UUIDv7 launch identity
- `profile.image` and `profile.command` become a digest-pinned Docker command
- `bootstrap_url`, `bootstrap_token`, and signed `bootstrap_claims` become launch-scoped bootstrap
  variables
- VM profiles must use `network: egress_private_overlay`; service readiness uses one bounded probe
  through the exact Tailscale device address

The adapter computes a full SHA-256 digest of the exact typed request and stores that digest before
the first Tailscale or compute-provider call. Reusing a launch identity with different content is
rejected.

## AMI and secret contract

The configured AMI or Droplet image must provide cloud-init, `tailscaled`, Docker Engine, and CA
root certificates before `runcmd` runs. The generated cloud-init uses `tailscale up` and starts the
immutable image reference as `docker run IMAGE COMMAND...`; it applies `--cpus` from `cpu_millis`
and `--memory` from `memory_mib`.

The adapter host must itself be a stable, authorized Tailscale device with routing access to the
managed tailnet. The readiness probe uses only the worker's `100.64.0.0/10` or `fd7a:115c:a1e0::/48`
address and makes one bounded TCP or HTTP request. This host device is not tagged as a worker and is
never selected or deleted by the lifecycle cleanup.

Each `allowed_secrets` binding is resolved from `CLOUDECK_SECRET_<binding>` in the adapter process.
Binding names must contain only ASCII letters, digits, and underscores. Values are written to a
root-owned mode `0600` launch file and passed only to the worker container. A
`registry_auth_secret` uses the same environment naming and must contain `username:password`; it
is used only for `docker login`, then removed and is not passed to the worker.

Secret values are not written to SQLite, logs, errors, or debug output. Missing or unsupported
secret bindings reject the launch before any provider call.

## Identity and recovery rules

- EC2 `ClientToken` is exactly the CloudDeck launch UUID. EC2 recovery uses only that token.
- Droplet names are `cloudeck-{launch_uuid}`. Managed Droplets carry `cloudeck-managed` and a
  deterministic `cloudeck-launch-{launch_uuid}` tag. A create submission is fenced in SQLite
  before the API call. An uncertain DigitalOcean create is recovered by one exact name-and-tag
  lookup; the adapter never submits a second Droplet while the first result is uncertain.
- A Tailscale key is generated immediately before a new compute submission with
  `reusable=false`, `ephemeral=true`, `preauthorized=true`, and `tag:cloudeck-managed`. The key
  is inserted into user data in memory and is not persisted.
- Tailscale devices are discovered by exact deterministic hostname plus the managed tag. A device
  id is recorded only when one unique device matches. Termination and absence proof use that exact
  recorded id. An unrelated device is never deleted.
- The local SQLite store serializes reservations and enforces the configured managed-device
  budget. The adapter also makes one Tailscale tagged-device count observation before each new
  key. It never runs a polling loop: each route makes at most one observation per external
  lookup, with separate exact observations for compute and Tailscale.
- A delete acknowledgement is not absence proof. Call `prove-absence` after termination.

## Deployment

`deployment/cloudeck-vm-provider.service` is a systemd unit template. It expects an environment
file owned by root with mode `0600`, a writable state directory, and a reverse proxy or private
network path for the authenticated adapter routes.

The service should run with a dedicated unprivileged account. Restrict outbound access to the
configured AWS, DigitalOcean, and Tailscale HTTPS endpoints where the deployment supports egress
policy.
