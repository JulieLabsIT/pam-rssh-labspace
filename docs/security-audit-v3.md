# LabSpace security review — V3 to release candidate
Review date: 2026-12-31. Baseline: `f14d1636f7a1d2fc48de5fc29fb81c00b42e5696` (security/authorized-keys). Scope: Linux PAM authentication, policy files, agent wire protocol, signature verification, build and deployment. This is a maintainer-side review, not an independent audit or certification. Production status: **not yet approved**.

## Threat model

Treat the calling user, the agent socket path and all agent responses as untrusted. Trust the Linux kernel, root-managed policy and PAM configuration, enrolled public keys, and cryptographic libraries. An attacker who already controls root on the server is outside the module's protection boundary. A forwarded agent can receive requests from the remote host; it is not a safe place to expose unrelated credentials.

## Findings and candidate changes

| Priority | Baseline finding | Candidate mitigation / residual |
| --- | --- | --- |
| High (deployment) | A forwarded multi-key agent exposes unrelated identities to the remote host. SSH client key selection does not restrict forwarded agent identities. | Operational requirement: isolate the production agent and use a dedicated FIDO credential. Do not deploy with a general-purpose forwarded agent. |
| High (policy) | Unknown sshd options were ignored; malformed lines skipped; duplicate keys selected by first match. A typo or unsupported restriction can weaken policy. | Reject entire malformed policy and duplicate keys; accept only the two implemented flags. Add `fido2=touch` and `fido2=verify`; neither permits software keys or no-touch keys. |
| Medium/High (privilege boundary) | Root PAM could connect to a caller-selected socket without peer identity verification; explicit numeric TCP was supported. | Unix only; socket file type/UID and connected peer UID checked before messages. Pathname precheck is not race-free; the connection itself remains privileged. No demonstrated privilege escalation. Future work: privilege-separated connection. |
| Medium (availability) | Each sign request had a deadline, but repeated requests could accumulate very long waits. | Deduplicate identities, limit sign attempts to three, cumulative 65-second agent I/O budget. NSS, file reads, PAM conversation and crypto are outside that budget. |
| Medium (build integrity) | LabSpace CI actions were referenced by mutable tags. | Pin checkout and upload to reviewed full commit SHAs in the two LabSpace workflows. Runner, Rust toolchain, package repositories and upstream release workflows remain separate supply-chain concerns. |
| Medium (robustness) | A logging failure could panic; PAM authentication had no explicit panic boundary in this module. | Best-effort stderr fallback, catch ordinary unwinding panics in sm_authenticate; aborts/FFI and memory exhaustion are not caught. |
| Low/legacy | Legacy algorithm support remains available in per-key policy. | A FIDO-only profile excludes software algorithms. Review removal of DSA and weak legacy algorithms before a general-purpose stable release. |

## Baseline controls retained

- Explicit root-owned regular key file; no symlinks, writable ancestors, multiple hardlinks or external commands. File limits and descriptor-based traversal.
- Bounded incoming agent frames and fields, exact decoding, signature algorithm/key-type checks. Cryptographic verification uses OpenSSL; unpredictable signing challenges.
- Both FIDO presence (UP) and user verification (UV) are checked against signed flags when required. UP/UV alone are not hardware attestation.
- No claims of CVE absence: RustSec checks known advisories for the lockfile; system packages and native libraries require separate ongoing maintenance.

## Release gate

- [ ] Candidate compilation, unit tests, real PAM integration, dependency audit and static analysis on pinned source. CI artifacts are not signed releases.
- [ ] Verify on Aetherion with the actual Windows forwarded agent: peer UID, touch-only and verify-required keys, wrong key, PIN/touch refusal, absent token/agent, password fallback after sudo cache invalidation.
- [ ] Use a dedicated FIDO credential with UV and touch for Aegis; verify the forwarded agent exposes only that credential, and never approve unexpected token prompts. Separate the login credential from the sudo credential.
- [ ] Review remaining FFI and unsafe code/dependencies (including PAM bindings), exercise malformed protocol input with fuzzing, and seek independent security review.
- [ ] Review release/package workflows, pin build environment, prove provenance and sign release artifacts; verify target ABI/OS security updates and make rollback available.
- [ ] Staging on a clone or separate service with a tested recovery console, independent password, and root-owned policy. Test actual sudo only with a recovery session open.
- [ ] Approve and tag only after review. Never treat a green workflow or matching checksum as proof of absence of vulnerabilities.

References:
- https://man.openbsd.org/ssh (agent forwarding caution)
- https://man.openbsd.org/ssh_config (IdentitiesOnly and ForwardAgent)
- https://man7.org/linux/man-pages/man7/unix.7.html (SO_PEERCRED)
- https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions (immutable action references)

No main branch change, production deployment, or release requested by this review.
