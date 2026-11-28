# Release transport

The reviewed GHCR workflow copies the exact packaged Workspace ZIP into this
directory before the release Docker build. The workflow verifies the archive
inside the pulled digest equals the separately attested Workspace bytes before
signing the shared identity. Ordinary local builds contain only this README;
absence of the release archive is not a deployable release.

After independent provenance and release identity validation, an operator can
extract the archive from the admitted immutable image into owner-only staging
without executing its application or mounting live data. Continue to use the
existing release metadata, Workspace verifier and per-target deployment checks.
This is transport only, not permission to deploy or replace a live web root.
