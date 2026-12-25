# Redis Per-Tenant ACL Isolation

PH Panel agents can share a single Redis instance across all hosted applications
while still keeping each tenant's keys private. This page explains how the
isolation works, what to configure, and the mandatory operator steps that turn
it into a real security boundary.

## What it does

When `apps.redis.enabled` is true and the app engine is wired with a
`RedisACLManager`, every new install receives a dedicated Redis ACL user of the
form `t_<8-hex-tenant-tag>`. The user is constrained to the key namespace
`ph_<tenant-tag>_*` so it cannot read or write keys belonging to other tenants.
The credential is generated once with 32 characters of cryptographically random
entropy, sealed under AES-256-GCM in the bbolt state store, and re-asserted
idempotently on every install (surviving Redis restarts or ACL reloads).

### Per-tenant ACL rule

The following rule is applied via `ACL SETUSER` on each install:

```
ACL SETUSER t_<tag> on resetpass ><password> resetkeys ~ph_<tag>_* resetchannels
    +@all -@dangerous -@admin -@scripting -acl +info
```

| Modifier | Effect |
|---|---|
| `resetpass ><password>` | Only the stored password works; an earlier one stops working |
| `~ph_<tag>_*` | Key-pattern filter: the user can only access keys whose name starts with `ph_<tag>_` |
| `+@all` | All commands are allowed as a base |
| `-@dangerous` | Removes `FLUSHALL`, `FLUSHDB`, `KEYS`, `CONFIG SET`, `DEBUG`, `MIGRATE`, and similar |
| `-@admin` | Removes `CLUSTER`, `REPLICAOF`, `SAVE`, `BGSAVE`, etc. |
| `-@scripting` | Removes `EVAL`, `EVALSHA`, `FCALL`, `SCRIPT LOAD` — a large CVE-prone surface that the WordPress object cache does not need |
| `-acl` | The user cannot read or modify ACL rules |
| `+info` | Grants `INFO` again, which the Redis Object Cache plugin reads for its diagnostics. The plugin does not use `CONFIG`. |

`CONFIG GET` stays denied because it returns the `requirepass` password in plain
text.

**Residual disclosure (accepted):** with `INFO`, a tenant authenticated as its own
ACL user can read server-wide statistics (memory, client counts, aggregate key
counts) but **not** any other tenant's key values and **not** the server
configuration.

The agent applies the command part of this rule to every existing `t_<tag>` login
when it starts and every 5 minutes. Passwords and key patterns do not change, so
running applications keep their connection.

### Account removal

Removing an account retires its stored Redis credentials and quota together.
The agent disables and deletes the login, disconnects its clients and clears
its `ph_<tag>_*` keys in every database. A Redis outage does not block account
removal. Until cleanup succeeds, the old login may still work. The agent logs
the failure and retries at startup and every 5 minutes while Redis is enabled.
Cleanup scans for one account do not hold up other logins or the rule refresh.

Before granting a first login, the agent repeats the cleanup even if the
username has no stored credentials. If the old sessions or keys cannot be
removed, the app installs without Redis. A pending retry cannot erase a new
login for the same username.

## Upgrading from an agent that allowed `CONFIG GET`

Agents up to 1.8.0 let tenant logins run `CONFIG GET`. If your Redis uses
`requirepass`, treat that password as known to tenants and change it:

1. Upgrade the agent and wait until it has started. Run `ACL LIST` as the admin
   and check that no `t_` login has `+config|get`. If one still has it, look for
   a Redis warning in the agent log.
2. In `ACL LIST`, look for logins you do not know and remove them.
3. In an interactive `redis-cli` session, run `CONFIG SET requirepass <new>` and
   then `CLIENT KILL USER default`. Open sessions stay logged in until they are
   closed, even after a password change.
4. Put the new password in `redis.conf` and in `apps.redis.password` (or
   `acl_admin_password`), and restart the agent. Do not restart Redis for this:
   a restart drops tenant logins that are not in an ACL file.

**Drop-in install:** WordPress enables the object cache by **copying** the
`object-cache.php` drop-in and setting `WP_REDIS_SELECTIVE_FLUSH` — it does NOT run
`wp redis enable`, because that command issues `FLUSHDB` (which the ACL correctly
denies, since a shared logical DB flush would wipe every tenant). Cache flushes use
prefix-scoped `SCAN`+`DEL` instead.

**Residual:** `SCAN` and `RANDOMKEY` are not filtered by key-pattern, so a
tenant authenticated as its ACL user can enumerate other key _names_ (not
values). This is acceptable for a cache workload. `SCAN` is left available
because the WordPress Redis Object Cache plugin uses prefix-flush patterns that
rely on it.

## Configuration

```yaml
apps:
  redis:
    enabled: true
    host: "127.0.0.1"   # TCP host (ignored when socket is set)
    port: 6379           # TCP port (ignored when socket is set)
    socket: ""           # Unix socket path, e.g. /run/redis/redis.sock
    password: ""         # Password for the default Redis user (also used as
                         # the ACL admin password fallback when
                         # acl_admin_password is not set)
    acl_admin_user: ""   # Redis user that can run ACL SETUSER. Leave empty
                         # to use the default user.
    acl_admin_password: "" # Password for acl_admin_user. Falls back to
                           # password when empty.
```

### Choosing admin credentials

The agent uses the admin credentials to manage tenant logins, measure and evict
tenant keys, and clean up removed accounts. For a dedicated admin user, grant what
the agent needs and point `acl_admin_user` / `acl_admin_password` at it:

```
ACL SETUSER phpanel on ><password> ~* +ping +select +scan +unlink +eval
    +memory|usage +object|idletime +acl|setuser +acl|deluser +acl|users
```

`eval` runs the agent's own cleanup script, which also needs `select`, `scan` and
`unlink`. Without them an account's first app install gets no Redis. Without
`acl|users` the agent cannot update existing tenant logins and logs a
warning. Without `acl|deluser` the agent can disable a login but cannot close
its existing connections, so it refuses to grant a new login. Keep this password secret: a user that can run `ACL SETUSER` can give
itself any permission.

For simpler setups, set `requirepass` on the default user and use that value as
`password`. The agent's admin user then has full access to the instance.

## MANDATORY operator step: lock down the `default` Redis user

> **The per-tenant ACL is only a real security boundary when the shared
> `default` Redis user is locked down.**

By default Redis ships with a `default` user that has no password (`nopass`)
and full access. If a tenant knows the Redis endpoint, they can connect as
`default` and bypass the `~ph_<tag>_*` key-pattern restriction entirely —
reading or writing any key on the instance.

You must choose **one** of the following:

### Option A — requirepass (simplest)

In `redis.conf` (or `redis.conf.d/*.conf`):

```
requirepass <strong-random-password>
```

Then set `apps.redis.password` (or `acl_admin_password`) in the agent config
to the same value. Redis automatically applies `requirepass` to the `default`
user.

### Option B — explicit ACL disable

Run once (or persist in `redis.conf` via `aclfile`):

```
ACL SETUSER default off
```

This disables the `default` user entirely. The agent's `acl_admin_user` must
then be a separately created user with the permissions listed under
[Choosing admin credentials](#choosing-admin-credentials).

### Verification

```sh
redis-cli -a <admin-pass> ACL LIST
```

The output for the `default` entry should contain `off` (Option B) or a
`#<password-hash>` (Option A). If you see `nopass` the `default` user is still
unauthenticated and the ACL isolation is ineffective.

### Agent startup warning

If `apps.redis.enabled` is true and neither `password` nor `acl_admin_password`
is set, the agent emits a `WARN`-level log line at startup:

```
Redis per-tenant ACL isolation enabled but no admin credentials configured:
the agent is using the shared 'default' user, which is likely unauthenticated
(nopass) — tenants can bypass per-tenant ACLs by connecting as 'default'.
Lock down Redis (set requirepass or 'ACL SETUSER default off') and configure
apps.redis.acl_admin_user/acl_admin_password. See docs.
```

This warning does not prevent the agent from starting. Fixing it requires
the operator steps above.

## Per-tenant memory quota

### Plan limit and the zero-means-off rule

Every plan carries a `redis_max_memory_mb` field. A per-account
`override_redis_max_memory_mb` can replace it for individual tenants. The
effective quota is whichever value applies after the override resolves.

**`0` means Redis is completely off for that plan** — it is not "unlimited."
This is a deliberate divergence from the convention used by count-style limits
(where `0` often means no cap). A zero-quota tenant receives no Redis
integration at all: no ACL user is created, no `REDIS_*` environment variables
are injected, and the object-cache drop-in is not installed.

A value `> 0` is the per-tenant Redis cache ceiling in megabytes.

### Install gate

When the app engine processes an install request it evaluates two conditions
before enabling Redis for that tenant:

1. `apps.redis.enabled` is `true` in the agent config.
2. The tenant's effective quota is `> 0`.

Both must be satisfied. If either fails — including a quota-lookup error —
`REDIS_AVAILABLE` is set to `false` and the install proceeds without Redis
(fail-closed). A tenant whose plan has `redis_max_memory_mb = 0` therefore
never gets Redis configured, regardless of the global flag.

### How the quota reaches the agent

The panel propagates the resolved quota on the per-tenant `ResourceLimits`
proto message as `redis_max_memory_bytes` (bytes, uint64). The agent persists
this value per-tenant, keyed by Linux username, in its bbolt state store. The
persisted value is read both at install time (for the gate above) and on every
measurement tick.

### Measurement (~5-minute tick)

Once every ~5 minutes the agent scans each tenant's own key namespace and
reports aggregate usage back to the panel:

1. Execute `SCAN 0 MATCH ph_<tag>_* COUNT 100` (iterating until cursor = 0)
   as the Redis admin user to collect every key belonging to that tenant.
2. Call `MEMORY USAGE <key>` for each key and sum the results.
3. Report the total as the account's `redis_used_mb` via the panel API.

The panel stores `redis_used_mb` and exposes it in the account view as
`used / quota` (e.g. `14 MB / 64 MB`).

**Residual:** because `INFO` is granted again to the per-tenant
ACL user (see the residual-disclosure note above), the Redis `INFO memory`
output seen by a tenant's own WordPress Redis plugin reports instance-wide
memory — not that tenant's own footprint. A tenant's own usage is therefore
surfaced from the panel's stored `redis_used_mb` value, not from Redis `INFO`.

### Enforcement (eviction)

When a tenant's measured footprint exceeds its quota, the agent immediately
evicts that tenant's coldest keys until the footprint is back under quota:

1. Collect the tenant's keys via `SCAN` (same namespace as measurement).
2. Sort by `OBJECT IDLETIME` descending — most-idle (coldest) keys first.
3. Issue `UNLINK <key>` for each key in that order, re-checking the running
   total after each deletion, until the footprint is within quota.

Eviction runs as the Redis admin user and touches **only** keys whose name
matches `ph_<tag>_*` for the tenant being enforced — never another tenant's
namespace. Because Redis is used exclusively as a cache, eviction is safe: the
application repopulates evicted entries on the next cache miss.

**Granularity caveat:** enforcement is tick-based (~5 minutes). A write burst
can transiently push a tenant above its quota until the next tick. This is
acceptable for a cache workload — the data is not durable and the overshoot is
short-lived.

## Security summary

| Threat | Mitigated? | Notes |
|---|---|---|
| Tenant A reads Tenant B's cache keys (values) | Yes, when `default` is locked | Key-pattern `~ph_<tag>_*` enforces the boundary |
| Tenant A enumerates Tenant B's key _names_ | No (residual) | SCAN is not key-pattern-filtered; acceptable for cache |
| Tenant bypasses ACL via unauthenticated `default` | No until operator locks it down | See mandatory step above |
| Tenant executes EVAL/Lua scripts | No | `-@scripting` removes EVAL/EVALSHA/FCALL/SCRIPT |
| Tenant flushes the whole instance | No | `-@dangerous` removes FLUSHALL/FLUSHDB |
| Tenant reads or changes the Redis configuration | No | `-@admin` + `-acl` removes CONFIG/CLUSTER/ACL commands |
| New account with a reused username inherits cache access | No | Account removal deletes the login, keys and stored credentials |
| Tenant consumes unbounded cache memory | Yes, if quota > 0 on their plan | Agent-side eviction (coldest-first UNLINK) keeps each tenant's `ph_<tag>_*` footprint under its plan quota; enforcement is tick-based (~5 min) |
