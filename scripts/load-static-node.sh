#!/usr/bin/env bash
# Run only on a fresh, isolated static node. SyncState replaces the entire
# desired state. The benchmark restarts the agent and leaves its data intact.
set -euo pipefail
cd "$(dirname "$0")/../api/proto"
exec python3 - "$@" <<'PY'
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import uuid
import zipfile

parser = argparse.ArgumentParser(description="Load an empty static node on localhost.")
parser.add_argument("accounts", type=int)
parser.add_argument("sites", type=int, help="Sites per account")
mode = parser.add_mutually_exclusive_group(required=True)
mode.add_argument("--dry-run", action="store_true", help="Only print the desired state")
mode.add_argument("--disposable", metavar="AGENT_ID", help="Confirm this dedicated test node")
args = parser.parse_args()
if min(args.accounts, args.sites) < 1:
    parser.error("accounts and sites must be positive")


def account(i):
    domains = []
    for j in range(args.sites):
        name = f"site{j}.load{i}.example.test"
        domains.append({"name": name, "staticSite": {"site": name, "placeholder": True}})
    return {"id": str(uuid.uuid4()), "username": f"load{i}", "status": "active",
            "runtime": {"runtime": "static"}, "domains": domains}


tenants = [account(i) for i in range(args.accounts)]
if args.dry_run:
    print(json.dumps({"tenants": tenants}))
    raise SystemExit(0)

for tool in ("grpcurl", "nginx", "systemctl", "journalctl"):
    if not shutil.which(tool):
        parser.error(f"{tool} required")
for var in ("LOAD_CA", "LOAD_CERT", "LOAD_KEY", "LOAD_AUTHORITY"):
    if not os.environ.get(var):
        parser.error(f"set {var} for the test node's mTLS connection")
config = Path("/etc/phpanel/agent.yaml").read_text()
if not re.search(r"""^profile:[ \t]*(?:static|"static"|'static')[ \t]*(?:#.*)?$""", config, re.M):
    parser.error("expected a top-level static profile in /etc/phpanel/agent.yaml")


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def rpc(method, data):
    service, schema = "ProvisioningService", "provisioning"
    if method == "ServerStatus":
        service, schema = "HealthService", "health"
    elif method in ("UploadArchive", "Deploy", "GetSite"):
        service, schema = "SiteService", "sites"
    cmd = ["grpcurl", "-cacert", os.environ["LOAD_CA"], "-cert", os.environ["LOAD_CERT"],
           "-key", os.environ["LOAD_KEY"], "-authority", os.environ["LOAD_AUTHORITY"],
           "-import-path", ".", "-proto", f"agent/v1/{schema}.proto", "-d", "@",
           "127.0.0.1:9090", f"agent.v1.{service}/{method}"]
    result = json.loads(subprocess.check_output(cmd, text=True, input=json.dumps(data)))
    if result.get("error") or (method in ("SyncState", "ApplyChange") and not result.get("success")):
        raise SystemExit(f"{method} failed: {str(result)[:500]}")
    return result


status = rpc("ServerStatus", {})
if status.get("agentId") != args.disposable:
    parser.error("agent ID does not match")
if rpc("ListResources", {}).get("resources"):
    parser.error("node already holds resources")
start = time.monotonic()
rpc("SyncState", {"nodeId": args.disposable, "hostname": status["hostname"], "tenants": tenants})
print(f"initial sync: {time.monotonic() - start:.3f} s", flush=True)

archive = io.BytesIO()
with zipfile.ZipFile(archive, "w") as z:
    z.writestr("index.html", "Static load test")
data = archive.getvalue()
encoded = base64.b64encode(data).decode()
checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()


def publish(tenant, domain):
    slot = rpc("UploadArchive", {"tenantId": tenant, "maxBytes": str(len(data)), "data": encoded})
    release = str(uuid.uuid4())
    target = {"tenantId": tenant, "domain": domain["name"]}
    result = rpc("Deploy", {**target, "stagingId": slot["stagingId"], "releaseId": release,
                            "sha256": checksum})
    if not result.get("release", {}).get("live"):
        raise SystemExit("deploy did not activate the release")
    domain["staticSite"].update(placeholder=False, releaseId=release)
    rpc("ApplyChange", {"tenantId": tenant, "type": "UPDATE", "domain": domain,
                        "operationId": str(uuid.uuid4())})
    result = rpc("GetSite", target)
    if not result.get("vhostLoaded") or result.get("live", {}).get("id") != release:
        raise SystemExit("new vhost is not loaded")


# Measure a first publication with the other sites already live.
first = tenants[0]["domains"][0]
for tenant in tenants:
    for domain in tenant["domains"]:
        if domain is not first:
            publish(tenant["id"], domain)
start = time.monotonic()
publish(tenants[0]["id"], first)
print(f"first deploy: {time.monotonic() - start:.3f} s", flush=True)
start = time.monotonic()
subprocess.run(["nginx", "-t"], check=True)
print(f"nginx -t: {time.monotonic() - start:.3f} s", flush=True)


def property_of(unit, key):
    return output("systemctl", "show", unit, "-p", key, "--value")


master = property_of("nginx", "MainPID")
children = Path(f"/proc/{master}/task/{master}/children")
old = set(children.read_text().split())
start = time.monotonic()
subprocess.run(["nginx", "-s", "reload"], check=True)
while not set(children.read_text().split()) - old:
    if time.monotonic() - start > 120:
        raise SystemExit("nginx did not start new workers")
    time.sleep(0.01)
print(f"nginx reload: {time.monotonic() - start:.3f} s", flush=True)

# Startup runs a full reconcile. A second identical SyncState only diffs.
unit = "phpanel-agent.service"
subprocess.run(["systemctl", "restart", unit], check=True)
invocation = property_of(unit, "InvocationID")
if not invocation:
    raise SystemExit("cannot identify the restarted agent")
deadline = time.monotonic() + 900
while time.monotonic() < deadline:
    logs = output("journalctl", "--no-pager", "-o", "cat", f"_SYSTEMD_INVOCATION_ID={invocation}")
    entry = next((json.loads(line) for line in logs.splitlines()
                  if '"static node reconcile complete"' in line), None)
    if entry:
        break
    time.sleep(2)
else:
    raise SystemExit("no complete pass after 15 min, check the agent journal")
print(f"full reconcile: {entry['elapsed_ms'] / 1000:.3f} s, failures: {entry['failed']}", flush=True)
if entry["failed"] or entry["accounts"] != args.accounts:
    raise SystemExit("not every test account reconciled")
time.sleep(10)
for name in (unit, "nginx.service"):
    print(f"{name} memory at rest: {property_of(name, 'MemoryCurrent')} bytes")
if entry["elapsed_ms"] > 300000:
    raise SystemExit("full reconcile exceeded five minutes")
PY
