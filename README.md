# Mitosu release gate

This public repository is a deliberately source-free approval gate for Mitosu
production releases. It exists because GitHub Free does not support required
reviewers on environments in private repositories.

The gate never checks out private source, builds a product, signs an artifact,
holds a credential, or deploys anything. A reviewed workflow creates a
short-lived GitHub OIDC identity token whose audience is bound to the SHA-512
digest of a canonical release request. A private controller verifies that token
and independently verifies every private release fact before it may act.

## Trust flow

1. Private CI builds and tests an exact private-source commit.
2. An operator dispatches `Authorize release` with the version, source commit,
   private build run ID, release trust digest and one-time recipient details.
3. In independent review mode, GitHub pauses at the protected authorization environment.
4. The private controller supplies a one-time UUID and an ML-KEM-1024 recipient certificate.
   After authorization, an isolated self-hosted approval runner creates the canonical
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

## Release review mode

The policy currently selects `review_mode: operator` for the greenfield
rollout. The pinned operator can dispatch release and promotion without a
second reviewer. Configure both authorization environments without mandatory
reviewers. Repository reviews can still be requested separately.

Operator mode continues to require the pinned repository and environment
identities, protected main branch, current pinned CI check, completed first
workflow attempt, allowed dispatcher, exact OIDC-bound request and all private
build, artifact, signature and promotion evidence. Conflicting environment
decisions still stop authorization. The receipt stores a null reviewer ID
when GitHub records no review.

Initialize a fresh private authorization ledger for this greenfield rollout.
The controller refuses a ledger whose reviewer column requires a value,
preserving the distinction between an operator dispatch and an independent
review. No receipts are rewritten.

Select `review_mode: independent` to require recorded approval from a
different pinned reviewer and the matching GitHub protections. An omitted
mode retains the independent behavior. Unknown modes are rejected.

## Required repository configuration

- Repository visibility: public.
- Actions token default: read-only.
- Use both authorization environments pinned in the policy, each restricted
  to deployments from `main`. Independent mode also requires a reviewer.
- Runner group `release-approval`, restricted to this repository and the two
  approval workflows. Its disposable runner is isolated from private source,
  signing credentials, production networks, and persistent state; labels are
  `self-hosted`, `Linux`, `X64`, and `mitosu-release-gate`.
- Runner group `public-gate-ci`, accessible only to this repository. GitHub
  workflow restrictions require a pinned ref and therefore cannot represent
  arbitrary pull-request refs. This group instead contains only independently
  disposable zero-trust runners, has no credential or private/LAN/production
  access, and uses the unique `mitosu-public-gate-ci` label. The Python checks
  run on either X64 or ARM64 Linux. The VM is destroyed after each job and
  the group is never shared with another repository.
- Classic branch protection on `main` requires the pinned CI check and an
  up-to-date branch. Independent review mode additionally requires a current
  pull-request review and CODEOWNERS review. Apply it to administrators and
  disallow pull-request bypass, force pushes and branch deletion. The private
  controller separately pins accepted workflow commits.
- Each approval environment allows deployments only from `main`, uses its
  pinned environment ID and disables administrator bypass. Independent mode
  additionally requires the pinned reviewers and **Prevent self-review**.
  Every permitted dispatcher then needs another pinned reviewer. Configure
  those user IDs in both the release policy and GitHub environments.

Never add repository secrets, private source, product artifacts, deployment
credentials, signing credentials, or a pull-request-triggered job targeting the
approval runner. Never reuse either public-repository runner for a private
repository or a trusted workload.

## Controller and runner qualification

The runner sends its OIDC request credential directly to the validated GitHub
HTTPS endpoint. It requires an HTTP 200 response from that endpoint and
stops on redirects before sealing an authorization.

Set `MITOSU_RELEASE_RECIPIENT_CA_B64` on each protected approval environment to the unwrapped Base64 encoding of its independently approved ML-DSA-87 CA certificate in PEM format. Keep the corresponding signing key under private controller custody. Create the CA with `CA:true,pathlen:0`, certificate-signing key usage and a subject key identifier. Issue each short-lived ML-KEM-1024 recipient certificate directly from that CA with `CA:false`, `keyEncipherment` and an authority key identifier. The runner verifies the chain, validity and key algorithms before it requests a GitHub token. The dispatch input supplies only the recipient certificate.

### Prepare a one-time recipient on the private controller

Use a supported OpenSSL with CMS KEMRecipientInfo and `-recip_kdf`
on the controller, approval and CI runners. OpenSSL added that option
in [3.6](https://docs.openssl.org/3.6/man1/openssl-cms/#history).
Use the same reviewed executable on `PATH` for preparation and decryption.

Keep the ML-DSA-87 issuer key in private controller storage outside the
checkout. Provision an owner-only directory for pending requests. Use
the independently approved issuer certificate that matches the protected
environment pin. Run this command on the private controller only.

```sh
python3 -m release_gate.issue_recipient release \
  --store "$PENDING" --authority "$ISSUER_CERT" --authority-key "$ISSUER_KEY"
```

For stable promotion, replace `release` with `promotion`. The command
prints a JSON object containing only `controller_request_id` and
`controller_certificate_b64`. Pass those public fields to the matching
workflow with the approved operation facts. Keep the new directory
`$PENDING/<request-id>` private. It contains `recipient.pem` for registration
and `recipient.key` for local decryption. Use the exact PEM bytes for
`PendingOperation.certificate`. Discard the one-time key after the approval
commits or the request is abandoned. Start a fresh request on expiry.

The issuer generates a new ML-KEM-1024 key, puts the UUID in the certificate
serial and signs the operation kind in the subject. It verifies the chain,
usage and one-day lifetime and tests a CMS round trip before emitting the
public fields. The approval runner verifies the same bindings and requires
ten minutes of remaining validity. It checks the DER profile before requesting
a token and again before uploading the encrypted approval.

### Record the private operation

Initialize the private SQLite database with
`release_gate.controller.initialize_controller`. Use `register_pending`
inside a transaction to record the independently selected workflow
revision, canonical operation facts, dispatched run ID and the one-time
recipient certificate. Commit that record before retrieving the approval.
The facts are the canonical JSON bytes of the operation object, such as
the source repository, revision, build run, version and `trust_sha512` for a
release. The private controller obtains them from its own dispatch record.

Before dispatch, use the private release tooling to hash the reviewed
service URLs, CA bundles, admission keys, runtime keys and release public
key. Compare the 128 lowercase hexadecimal digits with the independently
recorded digest during review. Supply only this digest to the workflow for
the trust profile. The profile and signing material stay on private hosts.
The digest is part of the approved request, the pending operation and the
verified build receipt. Private assembly must match it before signing.
Changing any input requires a new review with a fresh request ID and
recipient. Earlier approvals without a digest cannot authorize a release.

Request v2 and sealed approval v3 both require SHA-512 request bindings.
Use a fresh private database for this protocol version. Initialization
rejects earlier database schemas and preserves their records.

Call `authorize_pending` with a connection outside a transaction and the
request ID, certificate and private key selected from private state. Supply
the retrieved request and envelope as data and use a read-only GitHub REST
credential scoped to Actions, Administration and Metadata on the gate
repository. The controller matches the registered facts, rejects reruns,
unseals CMS and verifies OIDC and the live review. Its required private
evidence callback receives the authenticated operation kind and registered
canonical facts after review. The callback validates an exact private
snapshot of the current build or promotion evidence and returns its
accepted bytes. The controller checks the same live review again after
that callback, before it opens the database write transaction.

The controller rechecks the registered operation in a SQLite write
transaction. It commits the SHA-512 evidence digest and single-use replay
receipt together before returning the reviewed authorization. The signing
or promotion step must use the exact snapshot covered by the digest.
If the controller stops after committing the authorization, the private
database retains the receipt and the evidence digest for reconciliation.
A refusal before commit leaves the operation pending.

The receiver bounds the DER input and requires one ML-KEM-1024 recipient,
HKDF-SHA256, AES-256 key wrap, and AES-256-GCM with a 16-byte tag. OpenSSL
authenticates the envelope in memory and matches the selected certificate.
The receiver then checks the canonical plaintext and its request digest.

`release_gate.oidc.verify_oidc` checks the exact accepted request bytes
against the independently approved workflow commit for that operation.
The verifier fetches GitHub signing keys over
HTTPS and verifies the RS256 signature, immutable owner and repository
IDs in the environment subject, workflow and run identity, audience and
freshness. The returned identity contains only the bound request digest,
operation, expiration and replay identifiers.

`release_gate.review.verify_live_review` checks the verified identity
and the same accepted request bytes. It verifies the current branch and environment protections
and requires a recorded approval from the pinned reviewer for the exact
environment and successful dispatch. GitHub exposes review history at run scope.
Use the first run attempt only. Retry with a fresh dispatch and pending UUID.
The `verify_protections` preflight can check either environment before dispatch.

The ledger records the reviewer's ID and environment ID and rejects reuse of
the token ID, pending UUID or run attempt. Qualify both operations with the
private evidence verifier and signing or promotion process before enabling
the workflows.
[GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc) · [GitHub review history](https://docs.github.com/en/rest/actions/workflow-runs#get-the-review-history-for-a-workflow-run) · [ML-KEM in CMS](https://www.rfc-editor.org/rfc/rfc9936.html)

### Private distribution build evidence

Use `release_gate.build_evidence.BuildEvidenceVerifier` as the controller's
evidence callback for a release. Supply the independently recorded private
repository and Build workflow IDs, a repository credential with Actions,
Contents and Metadata read access, and private download and snapshot paths.
The caller downloads each Actions artifact as a ZIP named `<artifact-id>.zip`
in the download directory. The verifier authenticates each ZIP against
GitHub's artifact metadata before inspecting its members.

The verifier requires the successful first manual Build dispatch at the
approved source on `main`, the matching Cargo version, and an unused release
tag. It requires the `Upload verified daemon` step and checks that each of
the four platform archives contains only the managed daemon. It also verifies
the VM host and guest components and the SBOM with the source and version in
its SPDX namespace. The controller checks the managed Cargo features, the
exact OpenMLS source for suite `0x0022` and the production dependency links
to the ML-KEM and ML-DSA implementations. It checks the separate HPKE
backend for recovery, hybrid Noise, device proofs, relay identity and the TLS
provider. Development and build dependencies cannot satisfy a production link.
The controller then rechecks the run, artifact catalog and tag. The private
snapshot contains read-only ZIPs and a receipt with their SHA-256 and SHA-512
digests. The inventory records the declared dependencies. Keep the linked
provider tests and executable trust checks.

Before signing, use `recheck_snapshot` with the evidence SHA-512 from the
committed controller receipt when inspecting archived evidence. For release
assembly, call `stage_committed_release` with a read-only controller database
connection, the approved request ID, the private snapshot and a fresh staging
path. It matches the consumed release approval to the pending operation and
its exact facts. It verifies each private archive copy against the committed
SHA-256 and SHA-512 before extracting the signing inputs. Promotion uses a
separate evidence verifier for the approved manifest and clean-install runs.
[Actions artifact API](https://docs.github.com/en/rest/actions/artifacts#list-workflow-run-artifacts) · [GitHub artifact digests](https://docs.github.com/en/actions/tutorials/store-and-share-data#validating-artifacts)

### Verify self-hosted execution

The private controller reads the [first attempt’s jobs](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt)
before and after checking each run’s artifacts. The existing Actions read
permission covers this request. Each required job must have a runner ID,
the reviewed self-hosted labels, the approved revision and successful
verification steps. A missing job, a changed assignment or an incomplete
response stops approval. The private receipt records the job and runner
IDs, labels and required steps for rechecking before signing.

| Dispatch | Required execution |
| --- | --- |
| Linux builds | Both targets cross-compile on self-hosted Linux x64. The x64 job also verifies the signed VM fixture and produces the SPDX inventory. |
| Mac builds | Apple Silicon and Intel run on their respective self-hosted architectures. Intel must also pass the executable architecture check. |
| Clean installation | Each dispatch uses a self-hosted Linux x64 controller with the `mitosu-clean-install-controller` label and verifies installation, enrollment and reboot. |

Every distribution job must build, check linked public trust and upload
its artifacts. The separate runtime workflow may appear as a skipped job
only if it has no steps or runner assignment. The controller rejects older
private receipts that omit the job records. Update the private verifier
and the reviewed workflow together when changing job or step names.
The release SBOM must show that the coordinator client and protocol share
a single Cargo registry release of Tonic 0.14 with AWS-LC TLS. The checked
production links connect both packages to Tonic and bind its TLS transport
to Rustls. The checked links also bind the protocol codec to the same
transport.

The records establish which jobs GitHub assigned. Worker isolation and
integrity still need independent review.

### Stable installer promotion evidence

Use `release_gate.promotion_evidence.PromotionEvidenceVerifier` as the
controller's evidence callback for promotion. Pin the private test
repository and workflow IDs, path and reviewed commit. Supply the
immutable release's manifest, bootstrap and detached proof alongside
the independently approved release key and the reviewed origin tools.
The bundle verifier must report the reviewed bootstrap SHA-512 after
verifying the ML-DSA-87 signature. Inspect the current stable state on the
trusted origin before dispatch.
Register and dispatch the release version, both signed SHA-512 digests,
four to sixteen unique clean-install run IDs, the reviewed signed-suite
qualification SHA-512, and the current stable generation and bootstrap
SHA-512. For an empty channel, use generation zero and an empty previous
digest. The canonical request records the empty digest as JSON null.
These facts are bound to the OIDC audience and the private pending operation.

Each approved run is a successful first dispatch on `main`. The
reviewed test workflow publishes `clean-install-<target>` artifacts,
each containing one `receipt.json`. Download the ZIPs into the private
download directory as `<artifact-id>.zip`. A receipt has
`schema` set to `io.mitosu.clean-install-evidence/v7`, plus `run_id`,
`target`, `version`, `release_url`, `manifest_sha512`, `bootstrap_sha512`,
`bundle_key_sha512`, `bundle_signature_sha512`, `ssh`, `coordinator_tls`,
`installation` and `checks`. Each receipt
must match the SHA-512 of the approved ML-DSA-87 DER public key and
the exact detached signature verified by the controller. The version 10
private evidence records those hashes, the installation measurements,
the SSH profile and both TLS observations. Renew the clean-machine evidence
if the key or signature changes, even when the installer bytes stay the same.
The verifier requires `clean_install`, `scope_identity`,
`initial_heartbeat`, `heartbeat_after_reboot`, `post_quantum_ssh` and
`post_quantum_coordinator_tls`
to be true. Each approved run must supply exactly one clean-install
receipt. The controller verifies the ZIP against the GitHub artifact
digest and requires all four targets before committing the evidence.
It rechecks target coverage and the approved run IDs before signing.

Before dispatch, collect the sanitized JSON summaries for the other sixteen
release suites in the private download directory. Use the filename
`qualification-<suite>.json` for each summary. Include the original
`testflight-release.json` from the reviewed Mitosu publication job. The
controller checks the delivery UUID, release proof digest, App Store Connect
build and successful internal group assignment from that receipt. Keep
screenshots, raw traces, credentials and signing material outside this
directory and the public gate.

The catalog uses `schema` `io.mitosu.release-qualification/v2`, `version`,
`manifest_sha512`, `bootstrap_sha512`, `ipad_delivery_sha512`, and a `suites`
object. Compute `ipad_delivery_sha512` from the original TestFlight receipt
bytes. The suite IDs
and required native platforms are defined in `release_gate/qualification.py`.
Record both native client platforms for Mac and Linux suites. The shared
terminal suite also requires a physical iPad. Either supported architecture
can satisfy a client platform where the suite allows alternatives.
Cloud access qualification uses the approved Mac app and Linux terminal.
The iPad cloud access suite also runs the approved TestFlight build on a
physical iPad. Copy the sanitized cloud suite result into each cloud access
summary under `cloud_access`. It carries MLS `0x0022`, room identity
continuity, hybrid TLS observations per client, and the verified release
receipts and Linux image ID.

For the shared terminal suite, include the E2E controller's
`shared-terminal-release.json` under `shared_terminal`. Use its 28 passing
checks, source revision and three native platforms in the summary. The gate
requires the signed Mac and Linux executable identities, the same physical
TestFlight build as the reviewed delivery, and the retired test account.
It also requires the enrolled MLS `0x0022` room and the hybrid TLS evidence
from all seven host, terminal and UI launch traces.

For hybrid Noise, include the original standalone runner result from each
native Linux architecture under `runner_reports`, keyed by `linux-arm64` and
`linux-x86-64`. The controller requires the same reviewed runtime lock,
immutable image index and protocol descriptor on both platforms, a distinct
executable digest for each, and the completed round-trip and rejection checks.
The reviewer also checks the runner lock proof, native execution records and
the separate Rust peer interoperability results.

For startup backup, include the two `startup-backup-release.json` receipts
under `startup_backup_runs`, keyed by `macos-arm64` and `macos-x86-64`. Use
the receipts emitted by the signed XCTest runner. The controller requires
all six passing tests, the native system credential profile on each
architecture, and the same signed Mac manifest and E2E revision. The
disk image, build provenance, and measured executable must be distinct
for each architecture. The reviewer checks both original distributions
and their independent release approvals.

Each record supplies its reviewed `source_sha`, `report_sha512`,
`mode` `signed-release`, integer counts `passed`, `failed` and `skipped`,
and the observed native `platforms`. The catalog does not include clean
installation, which remains covered by the four workflow receipts above.

Each summary uses `schema` `io.mitosu.release-qualification-report/v2`
and names its `suite`. Include the same `version`, `manifest_sha512`, and
`bootstrap_sha512` as the promotion request. Copy the observed `source_sha`,
`mode`, integer counts, and ordered platform list from the reviewed
summary into the catalog entry. The controller compares these fields in
addition to checking the summary's SHA-512 digest. Suite-specific observations
can accompany the required fields.

Every summary with a `physical-ipad` result includes an `ipad_testflight`
object. Record the observed installed bundle ID, marketing version and
build number in `bundle_id`, `version` and `build_number`. Set `distribution`
to `testflight` for an installation from the approved internal group.
Include `build_id` and `release_proof_sha512` from the original publication
receipt and its exact SHA-512 as `delivery_sha512`. The controller compares
this object against that receipt for all four suites. The reviewer checks
the installation and execution on the physical device in the original run
evidence before approving the catalog.

From a checkout of the release gate, supply the version and SHA-512 digests of
the approved installer manifest and bootstrap to build the catalog.

```bash
python3 -m release_gate.promotion_evidence "$private_downloads" \
  --version "$release_version" \
  --manifest-sha512 "$manifest_sha512" \
  --bootstrap-sha512 "$bootstrap_sha512"
```

The command verifies the 16 summaries and original TestFlight receipt using the
controller's validation rules, creates `suite-qualification.json` with private
permissions, and prints its SHA-512. An existing catalog is preserved.
Register the printed digest as `qualification_sha512` for the promotion
dispatch after independent review. The reviewer compares the reported
observations with the original run evidence,
including the approved artifact identities and physical iPad runs. The private
controller checks coverage, release binding and every summarized report digest
when it records approval and again before issuing a stable promotion.

The controller independently selects one payload per target from the signed
manifest at review and again before signing. Each `installation` record
must match its `payload_size` and `payload_sha512`. Both `initial_sha512`
and `after_reboot_sha512` must equal `executable_sha512`. Linux requires
the exact signed binary, including `executable_size`. On macOS the reviewed
test workflow measures the executable inside the verified package. Repeated
runs for the same target must report the same executable size and digest.

| System | ARM64 | x86-64 |
| --- | --- | --- |
| macOS | `aarch64-apple-darwin` | `x86_64-apple-darwin` |
| Linux | `aarch64-unknown-linux-musl` | `x86_64-unknown-linux-musl` |

Each machine must pass installation, enrollment and the reboot check.
Additional runs on one target cannot replace another target.

Each `coordinator_tls` record contains `initial_heartbeat` and
`heartbeat_after_reboot`. Both require full TLS 1.3 handshakes with
X25519MLKEM768, AES-256-GCM and ML-DSA-87. The controller requires a
distinct SHA-256 digest of the RFC 9266 channel binding for every boot
across all machines and rechecks the observations before signing.

Each receipt must include the observed SSH negotiation for `clean`,
`install`, `initial_heartbeat`, `reboot` and `heartbeat_after_reboot`.
macOS receipts also require `package`. All stages must show
`mlkem768x25519-sha256` key exchange, `ssh-mldsa44-ed25519` host
and login signatures and `aes256-gcm@openssh.com` in both directions.
The controller checks the complete set before committing approval and
rechecks the profile when issuing a promotion. Pin the matching test
workflow revision and obtain new receipts before promotion.

Call `issue_committed_promotion` after the controller commits the
review and its evidence digest. Reinspect the stable state and supply it
with the independent promotion key. The issuer checks it against the
reviewed predecessor before signing, including on first issuance. It
rechecks the approved snapshot and stores the detached approval before
returning it. A retry for the reviewed predecessor returns the stored
bytes. A changed predecessor requires a fresh reviewed authorization.
Pass the resulting JSON to the origin publisher. Use the version 2
promotion tool on both ends. It binds the release key and signature
hashes to the approval and verifies the bundle independently. The origin
checks the release and predecessor under the lock before changing the channel.

## Local checks

Use Python 3.10 or newer and a supported OpenSSL with the CMS options above.
[OpenSSL CMS options](https://docs.openssl.org/4.1/man1/openssl-cms/)

```sh
python3 -m unittest discover -s tests -v
python3 scripts/check_workflows.py
```

See [the threat model](docs/threat-model.md) and
[`policy/release-gate-v2.json`](policy/release-gate-v2.json) for the claims the
private controller must enforce.
