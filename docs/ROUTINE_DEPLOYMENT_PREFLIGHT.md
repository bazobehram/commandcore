# Routine deployment preflight

This check prevents a routine change being merged only to discover that its
new path is outside the existing production deployment scope. It evaluates
the exact prospective merge delta in the repository-policy workflow using a
conservative snapshot of the reviewed deployment path contract.

Put new CI-only helper scripts in `tests/` where possible. Existing approved
legacy CI entry points may be added or modified but not silently moved or
removed. An unfamiliar runtime path, type change or disallowed rename needs
explicit deployment-contract review. Do not broaden the host-side gate just
to make a check green.

This is an early source-path compatibility check, not authorization to deploy,
sign, or modify a host. Production still independently verifies current exact
main, release and image identity, signed artifacts, approved component scope,
health and rollback requirements. CI cannot attest that the deployed host
already has the matching reviewed executor or that an earlier release is live.
Keep this contract synchronized with reviewed host policy changes, and resolve
any scope mismatch before merging the next routine application release.
