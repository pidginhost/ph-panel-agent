# Cron Jobs in the Tenant Cgroup

By default, jobs launched by the system cron daemon run under `cron.service`'s
own cgroup. This means a tenant's cron processes would not count against the
tenant's `memory.max` cap — only the app runtime (PHP-FPM, Node.js, etc.) would
be constrained, while cron could consume memory freely.

When system provisioning is enabled, host bootstrap installs the distro cron
daemon (`cron` on Debian and Ubuntu, `cronie` on RHEL). It enables and starts
`cron.service` or `crond.service` on every bootstrap, including when the package
is already installed. Startup failures are reported, and bootstrap validation
requires the daemon to be enabled and active before scheduled jobs count as ready.

PH Panel routes every tenant cron job through `phpanel-cgexec`, a
small root-trampoline binary that places the job inside the tenant's own cgroup
before dropping privileges and executing the command.

## How It Works

The cron provisioner writes each tenant job to a file under `/etc/cron.d/`. Each
line uses the following format:

```
<schedule> root /var/lib/phpanel/bin/phpanel-cgexec \
    /sys/fs/cgroup/phpanel/tenant-<username>/cgroup.procs \
    <username> -- '<command>'
```

The `<command>` is single-quoted so cron's outer (root) shell passes the entire
command to `phpanel-cgexec` as one opaque argument. Any shell operators in a
tenant-authored command (`>>`, `&&`, `|`, `;`, `$(...)`, etc.) are therefore
interpreted only by the inner shell — after privileges are dropped and inside
the tenant cgroup — never by the root outer shell.

cron ends a command at an unescaped `%` and sends the rest to its standard
input, which would cut the line inside the quotes. The provisioner writes each
such `%` in the command and the comment as `\%`, so the job runs with the
command as written; a `\%` the tenant already escaped for crontab keeps that
meaning. Other backslashes retain their literal values on Debian cron and
Cronie, including repeated backslashes before a percent sign. Adjacent quoted
segments keep the command in one argument after either daemon parses it.
The file sets `MAILTO=""`: the agent has no tenant contact address,
and an unset `MAILTO` would mail every tenant job's output to root.
Each file is root-owned with mode `0600`, which Debian cron and Cronie both
accept, because tenant commands often carry credentials and tenant cron jobs
run outside a jail, with the host `/etc`. The next pass replaces files with the wrong owner,
group, permissions or link count even if the commands are unchanged. It also
removes the tenant's temporary copy left by an interrupted legacy write,
including on suspension or removal.

cron ignores a whole file over one line it cannot parse. The provisioner
therefore leaves out an enabled job cron would refuse and writes the account's
other jobs. That is a job with a value outside its field's range, an unknown
name, a step of zero or a step after a single value. On Debian and Ubuntu it is
also a job whose command field, with the `phpanel-cgexec` prefix, quoting and
comment, is over 998 bytes. Cronie takes up to 131071 bytes. Use spaces or
tabs between schedule fields. The agent logs a warning that names the job and the reason, never the command. Input the
panel never stores, such as a line break or a wrong number of fields, still
fails the stage.

The `root` user field is required because the system cron daemon must invoke
`phpanel-cgexec` as root so the binary can write to the cgroup hierarchy. The
job executes in three stages:

1. **Cgroup attach** — `phpanel-cgexec` writes its own PID into the tenant's
   `cgroup.procs` file and refuses to run the job if that fails (see below).
2. **Privilege drop** — the binary calls `setgroups`, `setgid`, and `setuid` to
   become the tenant's uid/gid, then re-checks `getuid`/`getgid` and aborts if
   it is still root.
3. **Exec** — the command is passed to `bash -c` as the now-unprivileged tenant
   user.

After step 1 the kernel moves the process (and all future children) into the
tenant's cgroup, so their memory maps against the tenant's `memory.max` exactly
as the runtime processes do.

## Fail-Closed Cgroup Attach

The system provisioner creates the tenant cgroup and writes its CPU, memory,
pids, and IO limits for every tenant, including tenants on the static runtime
that never launch a runtime process. Resume recreates it, since cgroupfs is
empty after a reboot.

If the attach fails, for example because the tenant's cgroup does not exist,
`phpanel-cgexec` exits with status 4 before dropping privileges and the job
does not run: outside the cgroup it would have none of the tenant's limits.
The write opens the existing `cgroup.procs` without creating it or following
a final symlink, and verifies that the opened file is on cgroup v2. Ordinary
files and FIFOs cannot be mistaken for a successful attachment. Cron output
mail is disabled, including failure diagnostics. The daemon may log the failed
exit, depending on its logging settings. The next reconcile recreates a missing
cgroup.

During deletion, a running job is killed with every other process left in the
tenant's cgroup, and the cgroup is then removed. If a process has not exited
5 seconds after the kill, the system stage returns an error before removing
the tenant's firewall rule, quota container, or account. Unknown descendants
are refused before any process is killed.

A pending removal blocks new runtime, command and cron launches, including
after an agent restart. The agent keeps a sibling `.removing-tenant-<username>`
cgroup until the old leaf is removed. A later provision or resume finishes
that removal before creating a fresh leaf; it never reuses a killed cgroup.
Do not remove this guard manually while the old leaf remains. Missing or
unreadable population data fails cleanup rather than treating it as empty.

## Security Model

### Not setuid

`phpanel-cgexec` is installed at mode **0755** — it is **not** setuid. The only
entity that invokes it as root is the system cron daemon, via the `root` user
field in each job line. A tenant who runs the binary directly gets only their
own uid and cannot gain any privilege from it.

### Input validation

Before touching any privileged resource, `phpanel-cgexec` validates:

- The username matches the agent's allowed charset (alphanumeric + hyphen/underscore, bounded length) and is not a reserved system account name.
- The resolved account's uid, primary gid, and every supplementary gid are
  at or above the tenant id floor
  (`UID_MIN`/`GID_MIN` from `/etc/login.defs`, default 1000). Root or a
  system account is refused before the cgroup attach and the privilege drop.
- The cgroup path argument is exactly
  `<configured-base>/tenant-<username>/cgroup.procs`
  — arbitrary paths are rejected.

### Command source

A tenant's cron `<command>` is **tenant-authored** — the panel lets a tenant
enter an arbitrary command. Because the cron line runs under the `root` user
field, the system cron daemon parses the command field with a root shell. To
keep tenant shell operators (`>>`, `&&`, `|`, `;`, `$(...)`, quotes,
whitespace) from being interpreted by that root outer shell, the cron
provisioner **single-quotes the entire command** at render time. The outer root
shell therefore delivers the whole command to `phpanel-cgexec` as one opaque
argv element. `phpanel-cgexec` runs that single argument via `bash -c` only
**after** dropping to the tenant's uid/gid and entering the tenant cgroup, so a
tenant's own operators execute on the inner, unprivileged, in-cgroup shell —
never on cron's root shell. The validated `<username>` (charset-checked) is the
only other tenant-influenced value, and it never reaches a shell.

### Privilege-drop verification

The binary verifies the privilege drop succeeded by calling `getuid`/`getgid`
after `setuid`/`setgid`. If it detects it is still running as root at the
exec point, it aborts rather than executing the tenant command as root.

### Security summary

| Concern | Outcome |
|---|---|
| Cron job memory escapes tenant `memory.max` | Resolved — job runs inside the tenant cgroup |
| Privilege escalation via `phpanel-cgexec` | Not possible — binary is 0755, not setuid; root invoker is cron only |
| Arbitrary cgroup path injection | Blocked — path is validated against `<base>/tenant-<username>/cgroup.procs` pattern |
| Tenant shell operators run on cron's root outer shell | Blocked — the whole tenant command is single-quoted at render, so the root shell passes it to cgexec as one opaque argument; operators run only on the inner, privilege-dropped, in-cgroup shell |
| Exec while still root | Blocked — privilege drop is verified; binary aborts on failure |
| Username resolving to root or a system account | Blocked: reserved names are rejected and the resolved uid/gid must clear the tenant id floor; the cron provisioner also writes a job line only for an account the system stage established |
| Other tenants reading a tenant's cron commands | Blocked: cron files are root-only (`0600`) |
| Cron job escaping tenant limits on cgroup error | Blocked: the attach fails closed and the job does not run; the system stage creates the cgroup for every tenant |

## No Additional Configuration

This feature is automatic. There are no new agent config keys. The cgroup paths
are derived from the tenant username using the same base path (`/sys/fs/cgroup/phpanel/`)
that the system provisioner creates when it sets up the tenant cgroup hierarchy.
