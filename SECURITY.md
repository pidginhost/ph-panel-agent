# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Older releases | No — please upgrade |

The agent runs with elevated privileges on production hosting servers. Security bugs are high-priority; expect fast turnaround.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report security issues by email to `support@pidginhost.com` with the subject line `[PHPANEL-AGENT SECURITY]`, or through GitHub private vulnerability reporting on this repository.

Please include:
- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof-of-concept (if safe to share).
- Affected version(s) and host OS.
- Any suggested mitigations you are aware of.

## Responsible Disclosure

- Acknowledgement within **2 business days**.
- Assessment and confirmation within **5 business days**.
- Target fix window: **14 days** for critical issues, **30 days** for others.
- Reporters are credited in the release notes unless they request otherwise.
- Please do not publicly disclose the issue until a fix has shipped.

## Scope

**In scope:** the agent daemon, its gRPC surface (ProvisioningService, ControlService, BootstrapService, FileService, etc.), the ACME subsystem, the update verification pipeline, the tenant isolation mechanisms (nsjail, cgroups, nftables).

**Out of scope:**
- Third-party dependencies — report those upstream.
- Hosts running the agent that you do not own or have explicit permission to test.
- Issues in the panel (PH Panel core) repo — use that repo's SECURITY.md.

## Cryptographic Assumptions

- The agent's private key lives at `certs_dir/agent-key.pem` (mode 0600) and is generated on first boot.
- The bootstrap flow pins the panel's CA by SHA-256 fingerprint, pre-seeded in the agent config by the operator. A fingerprint mismatch must be treated as a security incident — do not "just retry with the new value" without confirming the panel's CA was legitimately rotated.
- ACME account keys and other secrets in the bbolt state are AES-256-GCM encrypted under a data key wrapped by a key derived from the state key file (`state.key_path`, default `/etc/phpanel/state.key`, mode 0600, created once and never rotated). For databases created with a state key, a copied `agent.state` is unreadable without that key file; back the key up separately from state snapshots. Migrated databases also retain their legacy wrapping for rollback, which remains decryptable with the original agent identity key and machine ID; protect those backups too.
- Self-update binaries are GPG-signed and SHA-256-checksum-verified before replacement. Self-test is run on the replacement before the old binary is retired.
