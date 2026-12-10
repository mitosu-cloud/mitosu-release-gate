# Mitosu release gate

This public repository is a deliberately source-free approval gate for Mitosu
production releases. It exists because GitHub Free does not support required
reviewers on environments in private repositories.

The gate never checks out private source, builds a product, signs an artifact,
holds a credential, or deploys anything. A reviewed workflow creates a
short-lived GitHub OIDC identity token whose audience is bound to the SHA-256
digest of a canonical release request. A private controller verifies that token
and independently verifies every private release fact before it may act.

## Trust flow

1. Private CI builds and tests an exact private-source commit.
2. An operator dispatches `Authorize release` with the version, source commit,
   and private build run ID.
3. GitHub pauses at the protected `agent-release-approve` environment.
4. The private controller supplies a one-time UUID and an ML-KEM-1024 recipient certificate.
   After review, an isolated self-hosted approval runner creates the canonical
   request, asks GitHub for an OIDC token bound to its digest, and encrypts the
   token to that one-time certificate without writing it to disk.
5. The private release controller downloads the one-day encrypted artifact,
   verifies its pending UUID and certificate digest, decrypts it, validates the
   signed OIDC claims and request, consumes its `jti` and request ID exactly
   once, and revalidates the private source/build/artifact facts.
6. The private controller signs and notarizes the release. Credentials never
   enter this repository or its runner.
7. Promotion uses a second request, workflow, and protected environment after
   clean-machine E2E evidence exists.

Approval is an authorization input, not proof that a build is safe. The private
controller remains fail-closed and authoritative.

## Required repository configuration

- Repository visibility: public.
- Actions token default: read-only.
- Environments: `agent-release-approve` and `agent-release-promote`, each with a
  required reviewer and deployment branches restricted to `main`.
- Runner group `release-approval`, restricted to this repository and the two
  approval workflows. Its disposable runner is isolated from private source,
  signing credentials, production networks, and persistent state; labels are
  `self-hosted`, `Linux`, `X64`, and `mitosu-release-gate`.
- Runner group `public-gate-ci`, accessible only to this repository. GitHub
  workflow restrictions require a pinned ref and therefore cannot represent
  arbitrary pull-request refs. This group instead contains only independently
  disposable zero-trust runners, has no credential or private/LAN/production
  access, and uses the unique `mitosu-public-gate-ci` label. The VM is destroyed
  after each job and the group is never shared with another repository.
- Branch protection or a ruleset on `main`, including pull requests, passing CI,
  and CODEOWNERS coverage for workflow/policy changes. The private controller
  separately pins accepted workflow commits.

Never add repository secrets, private source, product artifacts, deployment
credentials, signing credentials, or a pull-request-triggered job targeting the
approval runner. Never reuse either public-repository runner for a private
repository or a trusted workload.

## Controller and runner qualification

The runner sends its OIDC request credential directly to the validated GitHub
HTTPS endpoint. It requires an HTTP 200 response from that endpoint and
stops on redirects before sealing an authorization.

Set `MITOSU_RELEASE_RECIPIENT_CA_B64` on each protected approval environment to the unwrapped Base64 encoding of its independently approved ML-DSA-87 CA certificate in PEM format. Keep the corresponding signing key under private controller custody. Create the CA with `CA:true,pathlen:0`, certificate-signing key usage and a subject key identifier. Issue each short-lived ML-KEM-1024 recipient certificate directly from that CA with `CA:false`, `keyEncipherment` and an authority key identifier. The runner verifies the chain, validity and key algorithms before it requests a GitHub token. The dispatch input supplies only the recipient certificate.

Use a supported OpenSSL release with ML-KEM-1024 and CMS KEMRecipientInfo support on the approval and CI runners and on the private controller. Before requesting a token, the workflow encrypts a public test message and checks its DER profile. It checks the actual envelope again before uploading. The interoperability tests exercise the executable named `openssl` on `PATH`. Generate a new ML-KEM-1024 key for each pending operation on the controller. Issue its X.509 recipient certificate using a separate signing key. The request binds the exact PEM certificate to the controller UUID and the OIDC audience.

Use `release_gate.envelope.unseal_for_pending_request` after the private controller has checked the request facts and run against its pending operation. Pass those exact accepted request bytes, the pending operation ID and kind, and the certificate and key selected from private state. The receiver bounds the DER input and requires one ML-KEM-1024 recipient, HKDF-SHA256, AES-256 key wrap, and AES-256-GCM with a 16-byte tag. OpenSSL authenticates the envelope in memory and matches the selected certificate. The receiver then checks the canonical plaintext and its request digest.

Pass the result and exact accepted request bytes to
`release_gate.oidc.verify_oidc` with the independently approved workflow
commit for that operation. The verifier fetches GitHub signing keys over
HTTPS and verifies the RS256 signature, immutable owner and repository
IDs in the environment subject, workflow and run identity, audience and
freshness. The returned identity contains only the bound request digest,
operation, expiration and replay identifiers.

Verify the live branch rules, required review and private release evidence
against that identity. Use `release_gate.ledger.initialize_ledger` in
private controller storage and call `consume_oidc` inside the transaction
that advances the pending operation. Commit it before starting a signing
or promotion action. The ledger rejects reuse of any token ID, pending
UUID or run attempt. Qualify both operations on the private controller
before enabling the workflows.
[GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc) · [ML-KEM in CMS](https://www.rfc-editor.org/rfc/rfc9936.html)

## Local checks

```sh
python3 -m unittest discover -s tests -v
python3 scripts/check_workflows.py
```

See [the threat model](docs/threat-model.md) and
[`policy/release-gate-v1.json`](policy/release-gate-v1.json) for the claims the
private controller must enforce.
