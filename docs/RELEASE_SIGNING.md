# Release signing

CommandCore Agent releases use Ed25519-signed manifests and immutable artifacts.

The release signing private key must be isolated from:

- the public Git repository;
- the internet-facing CommandCore server;
- enrolled Agents;
- ordinary application backups.

## Trust chain

A release process should:

1. build from a reviewed source commit and committed dependency locks;
2. record source commit, toolchain, target, artifact size, and SHA-256;
3. create a versioned manifest containing exact platform/architecture artifacts;
4. sign the canonical manifest offline or in an isolated signing environment;
5. independently verify the signature;
6. package installers with the trusted public verification key;
7. publish manifest and immutable artifacts over verified HTTPS;
8. retain previous known-good releases for rollback.

The signed manifest excludes its own signature field from the canonical payload.

## Device verification

Before activation, the installer/updater verifies:

- manifest signature;
- expected product/schema;
- supported platform and architecture;
- HTTPS artifact URL;
- exact artifact size;
- SHA-256;
- version ordering;
- locally trusted release key/origin policy where required.

A successful download is not sufficient evidence of authenticity.

## Key custody

Repository scripts may assist with signing, but no repository workflow should
require placing a private signing key on the public CI runner.

If a software key vault is used, document:

- key creation;
- encryption at rest;
- who can decrypt/sign;
- backup and recovery;
- rotation;
- compromise response.

Hardware-backed or isolated signing can replace a software vault without changing
the Agent trust model.

### Existing Windows operator vault and Linux helper release

An isolated, non-enrolled Windows operator workstation with the existing
current-user DPAPI Agent release vault can sign a reviewed Linux helper using
`scripts/sign_helper_release_windows.py`. The script requires the independently
trusted public-key SHA256, reviewed source commit, target version, architecture,
Python minor, bundle and offline wheelhouse. It verifies the candidate before a
local console confirmation and independently verifies the signed output. No new
key is created, no private seed is exported, and no installation or publication
is performed. Keep the signer isolated; transfer only approved signed artifacts.
The original PEM-based offline signer remains available. Never substitute a
private QA key for the official public release key.

### Windows x64 native Agent review handoff

Verify the main-only unsigned Windows candidate's GitHub provenance first.
Use `prepare_windows_release_review.py` with the reviewed source SHA, lock,
version, HTTPS origin and independently trusted release public key. The
existing isolated Agent release signer signs only that reviewed manifest.
On the isolated Windows operator workstation, `sign_windows_agent_review.py`
uses the existing DPAPI vault, checks the independently expected public-key
fingerprint, requires the operator to type a challenge containing the exact
reviewed manifest digest, then verifies the candidate again before signing.
It creates the verified acceptance-only feed in a new output directory. Never
run this wrapper on an enrolled machine or public CI runner. The externally
held release key is not exported or copied into the output.
For an already provisioned, non-enrolled offline Linux PEM signing
workstation, use `sign_windows_agent_review_offline.py` instead of DPAPI.
The existing key must match the independently trusted native release public
key and fingerprint. Run as the dedicated non-root local signer, verify CI
provenance first and confirm the exact manifest digest at the operator
console. No private key migration is required; the same acceptance-only
feed is verified before output. This is not automatic approval.
`stage_windows_signed_review.py` independently reconstructs the reviewed
manifest, checks its exact signature and binary, then prepares the separate
Windows versioned feed and pinned installer for isolated acceptance. It
refuses overwrite and produces a `SIGNED_NOT_ACCEPTED` receipt, **not** the
readiness config or interactive acceptance record. Never publish these files
on the live distribution root before actual interactive Windows acceptance.
No privileged helper or FULL_CONTROL is included in this handoff.

## Bootstrap limitation

Embedding a public verification key in an installer protects subsequent manifest
and artifact verification, but an attacker who can replace the installer through
the same bootstrap channel may also replace its embedded key.

For stronger bootstrap assurance, publish the installer hash and release-key
fingerprint through an independent channel and document manual verification.

## Release evidence

Each release should retain:

- source commit;
- CI run;
- toolchain versions;
- signed manifest;
- public-key fingerprint;
- artifact hashes and sizes;
- SBOM;
- dependency/vulnerability audit;
- platform acceptance results;
- update/rollback result;
- provenance record.

See RELEASE.md and PUBLIC_RELEASE_CHECKLIST.md.

## GHCR container image provenance

The protected GHCR tag workflow signs and verifies the immutable image digest
with GitHub Artifact Attestations. This is distinct from the isolated Ed25519
key used for native Agent manifests. A successful signature check identifies the
release artifact source/workflow; it does not approve deployment or imply runtime
parity across Public and Private. See [release metadata](RELEASE.md#immutable-ghcr-release-image-metadata)
and the protected two-target deployment process.

## Bind the signed Native release to reviewed source

The signed native Agent manifest includes the exact 40-character `source_commit`
from the validated unsigned CI candidates. The protected publisher requires
that signed field to equal the publisher workflow's `GITHUB_SHA`, in addition
to verifying both architectures, the offline signature and every artifact hash.
A signature by itself does **not** prove that a binary was compiled from the
claimed source: reviewer provenance of the unsigned candidate and protected
release approvals remain independent requirements. Old staged manifests without
a signed source commit must not be promoted by this publisher.
