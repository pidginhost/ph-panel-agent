# Web Application Firewall

Per-domain WAF built on nginx ModSecurity v3 with the OWASP Core Rule
Set. Tenants toggle it per domain from the panel; the engine mode is one
of:

| Mode | Meaning |
|---|---|
| `off` (default) | No ModSecurity directives are rendered for the vhost. |
| `detect` | `SecRuleEngine DetectionOnly` — requests are inspected and logged, never blocked. The recommended rollout mode. |
| `on` | `SecRuleEngine On` — matching requests are blocked. |

Subdomains follow their parent domain (longest FQDN suffix match), the
same inheritance rule MultiPHP uses for PHP versions.

## Host preparation

When `provisioners.web` is `nginx` and `provisioners.security.waf` is not
`"off"`, host bootstrap installs the engine and rules on the debian
family (`libnginx-mod-http-modsecurity`, `modsecurity-crs`) and writes
the agent-owned tree `/etc/nginx/modsec/phpanel/`:

- `modsecurity.conf` — includes the distro's complete engine baseline,
  then applies PH Panel's audit-log settings. The audit trail keeps only
  transaction metadata and rule messages (`AHZ`), not raw request headers,
  bodies, responses, or upload metadata. It deliberately sets no
  `SecRuleEngine`; the mode is applied after the distro baseline.
- `crs.conf` — includes the distro OWASP CRS setup and rules.
- `csm-pack.conf` — vendored CSM SecLang rule pack, ported from CSM 4.8.0
  (IDs 1900000-1900999, remapped out of OWASP CRS's reserved 900000-999999
  namespace: webshell kits, PHP-execution-in-uploads, WordPress CVE virtual
  patches including LiteSpeed Cache role simulation (CVE-2024-28000), and
  the PHP session upload-progress filter for PHP2Shell). Path rules
  normalize encoded and dot-segment forms, and the retained endpoint rate
  limits use a client-address-keyed collection isolated by each vhost's
  `SecWebAppId`, preventing one hosted site from consuming another site's
  limit.
  The user-enumeration guard (`1900112`) covers the `wp-json` path and the
  `rest_route` query and POST form fields in any letter case, including
  requests with a method override. It preserves cookie-authenticated
  WordPress admin requests that carry `X-WP-Nonce`.
  CSM's separate exemption for a bare `wordpress_logged_in_` cookie is not
  ported.
  The LiteSpeed guard covers the same users routes and admin pages.
  Unrelated REST routes remain available to public crawlers.
  Refreshed manually per agent release by porting each CSM change; the
  agent's copy is adapted to nginx ModSecurity v3 and is not a verbatim
  copy.
- `.ready` — atomically published only after package artifacts and all
  three managed files have converged. The web provisioner requires the
  supported marker version and non-empty regular managed files before
  enabling a vhost.

RHEL-family hosts have no packaged nginx connector; bootstrap skips them
and clears any stale readiness marker, so WAF-enabled domains fail their
web provisioning closed. Setting `provisioners.security.waf` to `off`
does the same without uninstalling packages. RHEL support arrives with
self-built packages on the mirrors (the nsjail packaging precedent).
A failed package transaction also leaves readiness unpublished because
the installed module or CRS may have changed before the error surfaced.

The same readiness check is what the agent reports to the panel as the
node's `waf` capability on every heartbeat (see
[Control channel](control-channel.md)). Both paths call one function, so
the capability and the fail-closed render condition cannot drift: if the
panel shows the control, the node will provision it. On a node without the
capability the panel disables the per-domain WAF control instead of
letting a tenant request a mode that would fail.

## Per-domain rendering

The web provisioner writes
`/etc/nginx/modsec/phpanel/domains/<fqdn>.conf` (engine mode, per-vhost
persistent-collection namespace, and the include chain) for every enabled
vhost and renders

```nginx
modsecurity on;
modsecurity_rules_file /etc/nginx/modsec/phpanel/domains/<fqdn>.conf;
```

into the vhost server block. Rule files are pruned when a domain
disables the WAF, is removed, or the tenant is deprovisioned. A tenant
requesting the WAF on a host whose base tree is missing fails
provisioning before any config is written — never silently unprotected.
Domain and subdomain names are validated as filesystem-safe ASCII DNS names
of at most 250 bytes before any provisioning mutation, so desired-state input
cannot escape the managed rules directory or inject a directive. Enabled rule
files and vhosts are installed atomically without following destination
symlinks, and an enabled rule file lands before the vhost that references it;
when disabling the WAF, the vhost reference is removed before its now-unused
rule file. Web and SSL nginx lifecycle mutations and certificate-renewal
reloads share one process-wide lock so a background reconcile, an RPC-driven
update, and certificate activation cannot interleave. Slow ACME network I/O
does not hold this lock. Before SSL or ACME rewrites a WAF-enabled vhost, it
verifies that the rules file is regular, mode `0644`, and exactly matches the
requested WAF mode; a missing or stale file fails the SSL provision without
replacing the last known-good vhost.

In blocking mode, nginx accepts the smaller of 64 MiB and the
[site's request limit](runtimes.md#php-settings). The limit includes all
multipart fields and the space used by headers and boundaries in the body.
nginx refuses larger requests with HTTP 413 before ModSecurity reads the body.
The per-domain rules override the distribution's ModSecurity request body
limit with 64 MiB after loading the base configuration. ModSecurity needs
about six times the body size in memory, so do not raise this limit on a
shared server. Detection mode keeps the site's own limit.
Large binary files can still match an OWASP CRS rule by chance and get HTTP 403.
The audit log names the rule.

The agent-controlled `/.well-known/acme-challenge/` location disables
ModSecurity locally so tenant rules cannot block certificate issuance; the
rest of the vhost remains protected.

## CSM integration

The audit log is written to `/var/log/nginx/modsec_audit.log`, the path
CSM's nginx profile watches. On CSM-enabled hosts the agent's CSM
drop-in also pins `web_server.modsec_audit_logs` to it, so ModSecurity
deny events feed CSM's escalation pipeline (repeat offenders to
nftables, findings to the panel) with no additional configuration. CSM
itself ships no inline WAF; this subsystem is the inline half, CSM is
the response half.

Vhost error logs live in the tenant domlogs tree, which CSM does not read,
so on agent nodes an audit entry is what makes a deny count toward a ban.
Rule `1900134` denies a PHP upload-progress field from a browser (the
request carries `Origin` or `Sec-Fetch-Site`) without writing an audit
entry, because a third-party page can make a visitor's browser send it.
The deny still reaches the vhost error log. Requests without those headers
hit `1900133`, which is audited normally. This distinction also applies in
`detect` mode: neither request is blocked, and requests without browser
headers keep their audit entries. Browser upload-progress requests stay out
of the audit log even when the application returns an error. At nginx's
default log level, matching rules in `detect` mode leave no rule IDs in the
vhost error log. Use the audit log to inspect audited matches in that mode.

## Future work

Per-domain rule exclusions (`SecRuleRemoveById`) land in the per-domain
rules file when a tuning UI exists; CRS paranoia-level tuning and
RHEL-family engine packages are tracked separately.
