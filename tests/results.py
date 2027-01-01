"""Offline checks for the report CLI using a synthetic DNSBlast result."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

tool = Path(__file__).resolve().parents[1] / "scripts/results.py"
target = {"label": 'test"one'}
item = {"target": target, "qps": 100, "latency": {"p50_us": 1, "p95_us": 2, "p99_us": 3}}
run = {"schema_version": 1, "results": [item], "config": {"targets": [target]}}
with tempfile.TemporaryDirectory() as directory:
    old = Path(directory) / "old.json"
    new = Path(directory) / "new.json"
    old.write_text(json.dumps(run))
    item["qps"] = 110
    new.write_text(json.dumps({"schema_version": 1, "cases": [{"name": "default", "run": run}]}))
    cmd = [sys.executable, str(tool), str(new)]
    diff = json.loads(subprocess.check_output(cmd + ["--baseline", str(old)]))
    assert diff[0]["qps_change_percent"] == 10
    output = subprocess.check_output(cmd + ["--prometheus"], text=True)
    assert r'dnsblast_qps{case="default",target="test\"one"} 110' in output
    run["interrupted"] = True
    old.write_text(json.dumps(run))
    assert subprocess.run(cmd + ["--baseline", str(old)], capture_output=True).returncode == 2
print("Offline comparison and Prometheus checks passed")
