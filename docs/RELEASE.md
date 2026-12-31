# Release procedure

This procedure applies to public CommandCore source and binary releases.

## 1. Freeze the candidate

- choose the source commit;
- update VERSION and package metadata consistently;
- update CHANGELOG.md;
- confirm platform support claims;
- stop unrelated feature work on the candidate.

## 2. Repository gates

Run:

~~~bash
python scripts/public_repo_check.py
python scripts/secret_scan.py --history
~~~

Then run the complete CI matrix, including Python, Rust, security, and platform
candidate jobs.

No release proceeds with unexplained failing required checks.

## 3. Dependency and license review

Regenerate dependency inventory and SBOMs from the exact candidate.

Run Python and Rust vulnerability audits. Review licenses for the exact binary and
container distribution, including container/OS layers where applicable.

## 4. Platform acceptance

Run the acceptance matrix promised by PLATFORM_SUPPORT.md.

At minimum for a supported Linux Agent release, verify:

- clean install;
- enrollment;
- outbound reconnect;
- MCP core operations;
- revocation;
- service restart;
- host reboot behavior where claimed;
- signed upgrade;
- failed-health rollback;
- uninstall/reinstall behavior.

Use disposable or explicitly authorized machines.

## 5. Build artifacts

Build from the reviewed commit with committed locks.

Record:

- source commit;
- target triple/platform;
- toolchain;
- artifact filename;
- size;
- SHA-256.

Do not hand-edit a binary after recording provenance.

## 6. Sign

Create the versioned release manifest and sign it in the isolated release-signing
environment. Keep the private signing key off the public server, Agent, repository,
and ordinary CI logs/artifacts.

Independently verify the signature and every artifact hash.

## 7. Publish

Publish:

- source release/tag;
- release notes;
- signed manifest;
- immutable Agent artifacts;
- installer;
- SHA-256 values;
- SBOM/provenance;
- known limitations.

Do not publish unsupported-platform binaries in a way that implies stable support.

## 8. Post-publication verification

From a separate clean environment:

1. clone the public repository;
2. run public repository checks;
3. run representative tests/builds;
4. download the published installer;
5. verify signing material;
6. enroll a disposable device;
7. run safe MCP acceptance;
8. test upgrade/rollback when relevant.

## Versioning

Until 1.0, release-candidate versions may make incompatible changes when clearly
documented. Protocol compatibility should still be preserved where practical and
wire-incompatible changes must be explicitly versioned.

## Rollback

Keep the previous known-good server image/artifact and database backup before
production upgrades. Agent releases retain versioned known-good executables and
use fresh-health validation before committing activation.


## Immutable GHCR release image metadata

The protected main/tag GHCR workflow uses an immutable registry digest and verifies
the pulled image's OCI source and revision labels. It records both the
registry manifest digest reference (ghcr.io/...@sha256:...) and the pulled
platform-specific Docker image ID (sha256:...) in a CI artifact, together
with the source commit. These **different digest types are not interchangeable**.

A release job fails if the image has a missing/mismatched revision or
unexpected repository source label. The assertion is made against a freshly
pulled image at the exact registry digest, not a mutable image tag.

The uploaded digest report is a workflow consistency check; it is not itself a
cryptographic attestation or authorization to deploy.

The protected GHCR main/tag workflow additionally signs the exact OCI image digest
with GitHub Artifact Attestations (`actions/attest@v4`), pushes that attestation
to GHCR, and verifies it with `gh attestation verify` constrained by source
repository, exact signing workflow, source tag and commit. BuildKit provenance
remains enabled independently.

To independently verify an approved release image before promotion:

```bash
gh attestation verify oci://ghcr.io/OWNER/commandcore@sha256:IMAGE_DIGEST \
  --repo OWNER/commandcore \
  --signer-workflow OWNER/commandcore/.github/workflows/ghcr-publish.yml \
  --source-ref refs/tags/v1.0.0 \
  --source-digest COMMIT_SHA \
  --deny-self-hosted-runners
```

The first attestation only exists when the approved tag workflow has completed
successfully. Attestation does **not** confirm that either host runs this digest,
nor approve production promotion. Both hosts still require independent source
parity checks, protected approvals, canaries and rehearsed rollback.

## Native Linux release architecture completeness

The protected `publish-native-agent` workflow publishes a public Linux Agent
release only after a single externally signed manifest independently verifies
both `x86_64` and `arm64` artifacts. The verifier checks every listed
artifact's hash, size, filename and HTTPS release URL and rejects unexpected
files. An x86-only unsigned candidate can still be produced for review, but it
is **not** a complete public Linux release.

This gate does not create the signing key, sign unsigned CI candidates, publish
an Agent bundle automatically, or demonstrate user-facing installation. The
approved public key, isolated signing custody, clean-install/enrollment and
rollback evidence must be verified before the Public installer endpoints are
advertised as ready.


Reviewed pushes to `main` also build an immutable SHA-addressed candidate image.
The existing `ghcr-publish` environment remains protected; no PR or fork can
publish. The byte-parity gate must pass before provenance is attached. The
artifact records `source_ref`, `source_commit`, image digest and image ID.
A `refs/heads/main` attestation identifies a candidate, not deployment approval
or a native Agent release signature. Promotion still requires all exact-commit
checks, both target acceptance and independent local configuration.

### Rendered docs in the reviewed Workspace archive

The schema-2 Workspace release archive includes a separately hashed,
deterministically packaged rendered `docs/` tree from the exact source
commit, in addition to the existing `browser/` assets. The existing archive
attestation and image identity bind both trees. This requires a compatible
verified deployment consumer before publication; old schema-1 archives remain
readable by the updated consumer. A docs-only edit does not restart a running
server; the next admitted server/site release carries the current docs.
