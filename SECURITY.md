# Security policy

## Rented GPU trust boundary

Treat every rented GPU host and provider creation path as untrusted. The
provider or machine operator can inspect instance arguments, environment,
storage, processes, and memory. A verified or datacenter label can reduce some
risk, but it is not a secret-protection boundary.

Never provide a rented Vast.ai worker with:

- a GitHub PAT, OAuth token, GitHub App key, or GitHub CLI credential
- an SSH or GPG private key
- a registry push, delete, or administration credential
- a cloud, package-publisher, CloudDeck administrator, or CloudDeck operator
  credential
- a wallet mnemonic, passphrase, private key, recovery state, or other secret
  workload input

Put private Vast worker images in a dedicated registry account, group, or
project that contains only images intended for Vast workloads. The registry
must have no source-control authority and no unrelated images.

Give Vast a dedicated, short-lived, pull-only credential for one image
repository or worker class. It must not push, replace, delete, or administer
images. Assume that the credential is exposed as soon as it is sent to the
provider. Use a separate trusted-builder identity to publish signed images,
and deploy by digest. Never send the builder identity to Vast. Do not use GHCR
with a GitHub token for a Vast.ai launch.

A public digest-pinned image is also acceptable when disclosure is safe. It
does not need a registry credential. A private registry limits credential
blast radius, but it cannot stop the provider from copying an image that it is
allowed to pull.

A Vast.ai profile must keep `allowed_secrets` empty. The managed worker
protocol still gives the instance a launch-specific, one-time bootstrap
capability. That capability must expire, work only once, and grant access only
to its assigned queue. It is not permission to send reusable service
credentials to the worker.

Encryption in transit does not protect a secret after the worker decrypts it
in provider-controlled memory. Use rented Vast.ai workers only for workloads
whose inputs, intermediate values, and results are safe under this trust model.

## Cloudflare R2 credentials

Do not place a reusable R2 access key and secret key in a CloudDeck worker
profile. Keep the parent R2 credential outside agent, CloudDeck, and worker
environments.

For work that needs multiple R2 operations, mint one temporary credential for
the exact bucket and run prefix. Give it only the required object operations.
Its remaining lifetime must be more than zero and no more than 24 hours. Bind
the access key, secret key, session token, and absolute Unix expiry as four
separate values.

For one exact upload or download, use an object-specific presigned URL that
expires within 24 hours. Treat temporary credentials and presigned URLs as
bearer capabilities. Do not put them in logs, command arguments, persisted
requests, or tool output.

A Vast profile must not receive R2 credentials. It can receive a presigned URL
only for an object whose content is safe for the provider to copy and inspect.

## Reporting a vulnerability

Use the repository host's private security-advisory channel. Do not put a
credential, worker token, provider request, private image login, or sensitive
workload value in a public issue.
