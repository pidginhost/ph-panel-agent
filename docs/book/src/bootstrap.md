# Bootstrap

A new agent does not yet have a CA-signed certificate, so it cannot use mTLS
with the panel. Bootstrap is the one-time handshake that provisions that
certificate and transitions the agent from "trust the panel by fingerprint"
to "trust the panel by CA chain".

The agent hosts `BootstrapService` (`Initiate`, `Finalize`); the panel is
the client. The flow is operator-driven.

## Preconditions

The panel has been running at least once: it generates its root CA on first
start and stores it (AES-256-GCM-encrypted at rest) in the `pki_material`
table. The operator can see the CA fingerprint with:

```bash
phpanelctl info
# CA fingerprint : sha256:7c4f...ae2b
# CA not-after   : 2036-04-21T10:55:00Z
# CA subject     : PHPanel Root CA
```

## Sequence

1. **Operator creates the node** in the panel (UI or API), supplying the
   agent's address as `agent_url`.
2. **Operator mints a bootstrap token:**
   ```bash
   phpanelctl issue-token <node-id>
   ```
   The CLI prints a 32-byte hex token + the CA fingerprint and a snippet
   for the agent's `agent.yaml`:
   ```yaml
   bootstrap:
     token: "a9...f1"
     core_ca_fingerprint: "sha256:7c4f...ae2b"
   ```
   The token is single-use and expires 15 minutes after issue. Re-running
   `issue-token` invalidates any prior pending token for that node.
3. **Operator installs and starts the agent.** The agent generates an
   ECDSA-P256 keypair on first boot, listens on its configured port
   (`server.listen`) with a self-signed bootstrap cert, and waits for
   the panel to dial it.
4. **Operator runs:**
   ```bash
   phpanelctl bootstrap <node-id> --token <plaintext>
   ```
   The panel:
   - Dials the agent over TLS, presenting a two-cert chain
     `[panel-leaf, panel-CA]`. The leaf authenticates the panel to the
     TLS layer; the CA is there so the agent can extract and fingerprint
     it from `PeerCertificates[last]`.
   - Calls `Initiate(token)`. The agent verifies the token
     (constant-time compare), then authenticates the panel: the last
     certificate in the chain must match the pinned CA fingerprint, the
     leaf must chain to that CA with the client-auth usage, and the leaf
     must be the panel's own (CN `phpanel-core`). It then returns a DER
     CSR for its persistent keypair plus hostname and OS.
   - Signs the CSR with its root CA (CN = node UUID, SANs = agent
     hostname, 1-year validity).
   - Calls `Finalize(agent_id, signed_cert_PEM, ca_cert_PEM)` on the same
     connection. The request carries no token, so the agent authenticates
     the panel the same way as `Initiate` and accepts `Finalize` only
     after an `Initiate` on that transport connection succeeded. It then
     checks that `ca_cert` is one certificate matching the pin, that
     `signed_cert` is one certificate chaining to it for both server and
     client authentication with this agent's own key, and that its CN
     equals `agent_id`. It also checks the persisted private key before
     writing registration files. It writes `ca-cert.pem` with 0600
     permissions, stores the `agent_id` in its bbolt state, then atomically
     publishes `agent-cert.pem` with 0600 permissions last. It swaps its TLS
     listener from the bootstrap cert to the signed one, and scrubs the
     `bootstrap:` block from its config file.
5. **Panel marks the node bootstrapped** in its database (cert
   fingerprint, cert not-after, bootstrap timestamp) and atomically
   consumes the token.

After that, subsequent RPCs (`ControlService.Heartbeat`, `ReportEvents`,
`ProvisioningService.ApplyChange`, etc.) use full mTLS in both directions,
anchored by the shared CA.

## Authentication model

During bootstrap, the agent's identity is not yet verifiable, so the
panel dials with `InsecureSkipVerify: true`. The security posture relies on:

- **The bootstrap token**: only the holder of the token can complete
  `Initiate`; a MITM without the token cannot impersonate the panel.
- **The CA fingerprint pin**: the agent verifies the peer's leaf against
  the CA that matches the pre-seeded `core_ca_fingerprint` and requires
  the panel identity (CN `phpanel-core`, client-auth usage). The CA
  certificate is public, so appending it to a chain proves nothing; the
  caller must hold the panel leaf's private key. Agent leaves signed by
  the same CA fail the identity check.
- **Finalize is bound to Initiate**: `Finalize` gets the same peer
  verification and runs only after a token-checked `Initiate` on the same
  transport connection. Another connection must prove the token itself, even
  when it presents the identical panel certificate. Failed `Finalize` calls
  can be retried on the authorized connection. It verifies the issued
  certificate against the pinned CA and the agent's own key before writing
  anything, so a caller cannot register the agent under an `agent_id` or
  certificate of its choosing.
- **Short token TTL**: 15 minutes by default; leaked tokens have a
  small replay window.
- **Single-use**: the panel consumes the token atomically after
  successful `Finalize`; two bootstrap attempts with the same token
  cannot both succeed.

Once bootstrap completes the agent has the real CA cert on disk, and
all subsequent traffic uses `tls.RequireAndVerifyClientCert` on both
sides.

## Retry and failure modes

| Failure | Effect | Recovery |
|---|---|---|
| Wrong token | Agent returns `Unauthenticated`. Panel preserves the token for retry. | Re-run `phpanelctl bootstrap` with the correct token. |
| Wrong CA fingerprint | Agent returns `Unauthenticated`. Panel preserves the token. | Correct the agent's `bootstrap.core_ca_fingerprint` and re-run. |
| Caller is not the panel (leaf not signed by the pinned CA, or not CN `phpanel-core` with client auth) | Agent returns `Unauthenticated` on both RPCs and logs the peer. | Dial only with the panel's own leaf. |
| Bootstrap token or CA pin is unconfigured | Agent refuses startup; a misconfigured bootstrap service returns `Internal`, never the `Initiate` status meaning already registered. | Restore both bootstrap settings. |
| Connection reopened or agent restarted between `Initiate` and `Finalize` | `Finalize` returns `FailedPrecondition` (initiate has not succeeded on this connection). | Re-run `phpanelctl bootstrap`; `Initiate` runs again first. |
| Agent clock more than 5 minutes behind the panel | `Finalize` returns `InvalidArgument`: the new certificate is not yet valid. | Fix time sync on the agent host and re-run. |
| Network error before `Finalize` | Panel preserves the token. | Re-run `phpanelctl bootstrap`. |
| `Finalize` fails before publishing the agent certificate | Agent remains in bootstrap mode, including after restart. CA or agent ID writes can remain and are safe to repeat. | Repair the failed disk/state-store operation and retry bootstrap. |
| Agent committed registration, but the panel did not record it | `Initiate` returns `FailedPrecondition`, also after an agent restart. | Follow the panel's split-state recovery instructions: redeploy the agent with a fresh identity or reconcile the panel record. Issuing a new token alone does not reset registration. |
| Token expired | `phpanelctl bootstrap` fails at `Consume`. | Re-issue via `phpanelctl issue-token`. |

## Operator caveats

- The agent's `bootstrap.token` and `bootstrap.core_ca_fingerprint` are
  **removed from the config file automatically** after a successful
  `Finalize`. Do not check the post-bootstrap config back into version
  control expecting those keys to still be there.
- The agent's private key lives on disk at `certs_dir/agent-key.pem`
  with mode 0600. Repeated `Initiate` calls in one process use the same
  key. An unregistered agent regenerates it on restart, so retry the full
  handshake and sign the new CSR; a previously signed certificate is
  rejected. Registered agents retain their key across restarts.
- Registration, re-registration and certificate renewal write only the
  identity files in `certs_dir`. The state key at `state.key_path`, which
  protects the secrets in the state database, lives outside `certs_dir` and
  is never touched. Complete the state-key migration before removing
  `certs_dir` to re-register: if migration failed, the identity key there
  may still be the only way to recover sealed secrets. Startup waits and
  retries every 30 seconds on an incomplete legacy migration to preserve
  that recovery material without triggering rollback.
- The panel's CA private key is encrypted at rest in `pki_material`
  with `ENCRYPTION_KEY`. Losing that env var means losing the CA; plan
  backups accordingly.
