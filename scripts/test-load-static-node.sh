#!/usr/bin/env bash
# The dry run must work on a machine without an agent, nginx or grpcurl.
set -euo pipefail
script="$(dirname "$0")/load-static-node.sh"
"$script" --dry-run 3 2 | python3 -c '
import json, sys
tenants = json.load(sys.stdin)["tenants"]
assert len(tenants) == len({t["id"] for t in tenants}) == 3
assert len({t["username"] for t in tenants}) == 3
assert all(t["runtime"]["runtime"] == "static" for t in tenants)
assert all(len(t["domains"]) == 2 for t in tenants)
domains = [d for t in tenants for d in t["domains"]]
assert len({d["name"] for d in domains}) == 6
assert all(d["staticSite"]["placeholder"] and d["staticSite"]["site"] == d["name"] for d in domains)
'
if "$script" --dry-run 0 1 >/dev/null 2>&1 || "$script" 1 1 >/dev/null 2>&1; then
    echo "expected refusal of invalid size or missing execution mode" >&2
    exit 1
fi

# Simulate a disposable node. All host and RPC access stays inside the mocks.
python3 - "$script" <<'PY'
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch
import zipfile

source = Path(sys.argv[1]).read_text().split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
published = {}
state = {}


def query(command, **kwargs):
    if command[0] == "systemctl":
        return "123"
    if command[0] == "journalctl":
        return json.dumps({"msg": "static node reconcile complete", "failed": 0,
                           "accounts": 2, "elapsed_ms": 1500})
    assert command[0] == "grpcurl" and command[-2] == "127.0.0.1:9090"
    method = command[-1].split("/")[1]
    data = json.loads(kwargs["input"])
    if method == "ServerStatus":
        return '{"agentId":"lab","hostname":"lab.example.test"}'
    if method == "ListResources":
        return "{}"
    if method == "SyncState":
        assert len(data["tenants"]) == 2
        return '{"success":true}'
    if method == "UploadArchive":
        archive = base64.b64decode(data["data"])
        assert len(archive) == int(data["maxBytes"])
        assert "index.html" in zipfile.ZipFile(io.BytesIO(archive)).namelist()
        state["hash"] = hashlib.sha256(archive).digest()
        return '{"stagingId":"slot"}'
    if method == "Deploy":
        assert data["stagingId"] == "slot"
        assert base64.b64decode(data["sha256"]) == state["hash"]
        published[data["domain"]] = data["releaseId"]
        return '{"release":{"live":true}}'
    if method == "ApplyChange":
        site = data["domain"]["staticSite"]
        assert not site["placeholder"] and site["releaseId"] == published[site["site"]]
        return '{"success":true}'
    assert method == "GetSite"
    return json.dumps({"live": {"id": published[data["domain"]]}, "vhostLoaded": True})


sys.argv = ["load-static-node", "--disposable", "lab", "2", "2"]
env = {"LOAD_" + key: "test" for key in ("CA", "CERT", "KEY", "AUTHORITY")}
with patch.dict(os.environ, env), patch("shutil.which", return_value="tool"), \
     patch.object(Path, "read_text", side_effect=["profile: static", "1", "1 2"]), \
     patch.object(subprocess, "check_output", side_effect=query), \
     patch.object(subprocess, "run") as run, patch.object(time, "sleep"):
    exec(source, {})
assert len(published) == 4
assert run.call_count == 3
PY
