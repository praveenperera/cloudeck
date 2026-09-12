# Lease-scoped artifact access

Protocol version 3 lets a worker request short-lived access to an exact
artifact declared by its assigned work unit. The queue Durable Object is the
authority for every request. Cloudeck does not store or log the returned URL.

## Queue contract

A new queue must select protocol version 3. Artifact access can be disabled:

```json
{
  "protocol": {
    "version": 3,
    "artifact_access": {
      "mode": "disabled"
    }
  }
}
```

An artifact-enabled queue selects one administrator-configured issuer:

```json
{
  "protocol": {
    "version": 3,
    "artifact_access": {
      "mode": "issuer",
      "issuer_id": "validation-artifacts"
    }
  }
}
```

Each work unit declares its ordered access specifications. A specification is
part of the queue manifest digest:

```json
{
  "location": "r2://validation/campaign/slot-000/model.bin",
  "operation": "read",
  "not_after_unix_seconds": 1789000000
}
```

Version 3 supports the closed `read` operation. A declaration must expire no
later than the queue deadline. A version 2 queue cannot carry declarations.

## Resolution flow

The worker sends `resolve_artifact_access` through its authenticated Cloudeck
connection. The request contains:

- one UUIDv7 mutation identity
- the active queue, unit, worker, and lease identities
- the exact access specification from the assignment

The queue owner checks that the queue is active, the lease is active, the
lease belongs to the worker and unit, and the specification is an exact unit
declaration. It then calls the fixed private `ARTIFACT_ISSUER` service binding.
The issuer registry selects its reusable storage credential from the queue's
`issuer_id`. A worker does not receive that credential.

The issuer request has this shape:

```json
{
  "issuer_id": "validation-artifacts",
  "location": "r2://validation/campaign/slot-000/model.bin",
  "operation": "read",
  "expires_at_unix_seconds": 1789000000
}
```

The issuer returns one object-specific HTTPS URL and its absolute expiry. The
expiry cannot exceed the earliest of:

- 15 minutes after authorization
- the active lease expiry
- the declaration expiry
- the queue deadline

The queue rechecks authorization after the issuer call. A cancellation, lease
loss, or deadline transition during that call prevents the URL from reaching
the worker.

The resolve result is one of:

- `granted`, with the redacted URL value and expiry
- `retryable`, for an unpublished artifact, expired URL, or unavailable issuer
- `terminal`, for lease loss, cancellation, an undeclared object, changed
  content, or a passed deadline

An identical mutation replay can obtain a fresh bounded URL. Reuse of the
mutation identity with different request content is a conflict. Durable state
contains only the mutation identity, request digest, and outcome label.

## Worker runtime

The worker runtime pins the protocol accepted by the queue handshake. It
renews a short lease before resolution, requests a new URL after a retryable
expiry or issuer failure, and stops resolution after cancellation, lease loss,
or the unit deadline. `ArtifactAccessUrl` redacts its value from `Debug` and
`Display` output.

## Version 2 compatibility

Stored queues without a protocol field decode as version 2, and their request
serialization omits that field. This keeps their request and manifest bytes
unchanged. An identical creation replay for an existing version 2 queue stays
valid. Cloudeck rejects creation of a new version 2 queue.

Version 2 accepts only version 2 envelopes and cannot resolve artifacts.
Version 3 accepts only version 3 envelopes. Capability negotiation uses the
durable queue version instead of the newest version supported by the worker.

Before a version 3 deployment, list all nonterminal version 2 queues and prove
that their worker images still support version 2. Remove the compatibility
adapter only after those queues are terminal and the rollback interval ends.
