#!/usr/bin/env python3
"""Compare DNSBlast reports or render a snapshot in Prometheus text format."""
import argparse
import json
from pathlib import Path


def rows(path):
    report = json.loads(path.read_text())
    if report["schema_version"] != 1:
        raise ValueError("unsupported schema version")
    cases = report.get("cases", [{"name": "default", "run": report}])
    output = {}
    for case in cases:
        run = case["run"]
        if run.get("interrupted") or len(run["results"]) != len(run["config"]["targets"]):
            raise ValueError(f"incomplete case {case['name']}")
        for result in run["results"]:
            key = (case["name"], result["target"]["label"])
            if key in output:
                raise ValueError(f"duplicate case and target {key}")
            output[key] = (run, result)
    if not output:
        raise ValueError("empty report")
    return output


def metrics(row):
    run, result = row
    values = {key: result.get(key) for key in (
        "attempts", "responses", "successes", "timeouts", "errors", "truncated",
        "qps", "response_mbps", "authenticated_data", "rrsig_responses")}
    for p in ("p50", "p95", "p99"):
        us = result["latency"][p + "_us"]
        values[p + "_seconds"] = None if us is None else us / 1_000_000
    values["case_failed"] = int(bool(run.get("failures")))
    return values


def escape(value):
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def prometheus(data):
    for metric in metrics(next(iter(data.values()))):
        print(f"# TYPE dnsblast_{metric} gauge")
        for (case, target), row in data.items():
            value = metrics(row)[metric]
            if value is not None:
                labels = f'case="{escape(case)}",target="{escape(target)}"'
                print(f"dnsblast_{metric}{{{labels}}} {value}")


def delta(old, new):
    if old in (None, 0) or new is None:
        return None
    return round(100 * (new - old) / old, 3)


def compare(before, after):
    if before.keys() != after.keys():
        raise ValueError("case names or target labels differ")
    results = []
    for key, row in after.items():
        previous = before[key]
        old, new = metrics(previous), metrics(row)
        a, b = previous[0]["config"], row[0]["config"]
        changed = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
        results.append(dict(case=key[0], target=key[1], changed_settings=changed,
                            before=old, after=new,
                            qps_change_percent=delta(old["qps"], new["qps"]),
                            p99_change_percent=delta(old["p99_seconds"], new["p99_seconds"])))
    print(json.dumps(results, indent=2, allow_nan=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--baseline", type=Path)
    modes.add_argument("--prometheus", action="store_true")
    args = parser.parse_args()
    try:
        current = rows(args.report)
        if args.prometheus:
            prometheus(current)
        else:
            compare(rows(args.baseline), current)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
