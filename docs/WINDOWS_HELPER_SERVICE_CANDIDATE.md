# Opt-in Windows diagnostic helper service candidate

This is a distinct source/build candidate, not a supported privileged helper.
The default Agent and public permission ceiling remain STANDARD. No installer,
registration, signing, update, publication or FULL_CONTROL advertisement is
provided by this change.

The opt-in Cargo feature is `windows-helper-service-candidate` and the binary
target is `commandcore-windows-helper-service`. Its fixed SCM name is
`CommandCoreWindowsHelperCandidate`, and its local-only pipe is
`CommandCoreWindowsHelperCandidateV1`. It requires actual LocalSystem and the
SCM entrypoint, and independently provisioned administrator-controlled
configuration. There is no caller-supplied root, service name, or pipe name.
The existing disposable probe fixture remains separate and unchanged.

The service uses the Windows system volume, with fixed `CommandCore\Helper`
directories and executable filename. It pins the existing root, directories
and executable, rejecting reparse points, unexpected owners, untrusted ACLs
and multiple executable links. It conservatively requires a system root with
only simple allow ACEs and no unprivileged rights beyond read/execute; product
directories require protected DACLs. Some ordinary Windows installations
will fail this precondition. Do not alter system or Program Files ACLs to
satisfy it. Reported image pathname is not independent loaded-image
attestation. Secure installer custody and reviewed pre-start signature
verification remain required. An attacker with administrator authority is
outside the intended ordinary-user trust boundary.

A separately provisioned selected local SID, transport key, explicit probe
policy, owner public key, opt-in/recipient settings and existing writable
ledger are checked before requests. The service never creates or resets the
ledger. It shares a real-clock replay gate across probes and diagnostic
admission, verifies the kernel peer and requires the independently signed exact
`system.info` operation with empty arguments before durable consumption.
Its response is a fixed running-state diagnostic, bound to the request bytes.
No filesystem path, shell, process or general privileged operation is exposed.
Probe responses remain STANDARD/unavailable. A transport MAC alone does not
prove trusted server identity; the product client/installer trust binding
remains unimplemented.

Windows CI builds the candidate and runs focused admission and path syntax
tests. This is not a real SCM runtime test of the candidate, not signed
installation or interactive VM acceptance, and not release readiness.
