#!/usr/bin/env python3
"""Run Locksmith smoke against built binaries and write an evidence bundle.

Exit 0 only when the gate passes: contract matches the source, no case FAILs,
floors are met, the redaction scan is clean, and (release mode) nothing is
NOT_EXERCISED. See qa/README.md.
"""

from __future__ import annotations

import argparse
import datetime as dt
import subprocess
import sys
from pathlib import Path

QA = Path(__file__).resolve().parent
sys.path.insert(0, str(QA))

import pytest

from harness import uat
from harness.contract import check_source, coverage, fault_gaps, fault_waivers, load
from harness.evidence import Bundle
from harness.plugin import QaPlugin
from harness.redact import Canaries, scan_bundle
from harness.status import Status, gate
from harness.target import build_info

REPO = QA.parent


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(REPO), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bins",
        type=Path,
        required=True,
        help="directory holding locksmith and locksmithd",
    )
    parser.add_argument("--mode", choices=("pr", "release"), default="pr")
    parser.add_argument(
        "--suite",
        choices=("smoke", "uat"),
        default="smoke",
        help="smoke: contract cases; uat: journeys over the executable pages "
        "(docs/guide plus the pages in qa/harness/uat.py EXTRA)",
    )
    parser.add_argument(
        "--publish-figures",
        action="store_true",
        help="uat only: after a complete passing run, copy the figures the guide "
        "references into docs/guide/img",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="evidence bundle directory (must not exist)",
    )
    parser.add_argument(
        "-k", dest="keyword", help="pytest -k filter; marks the run not release-ready"
    )
    args = parser.parse_args(argv)
    if args.publish_figures and (args.suite != "uat" or args.keyword):
        parser.error("--publish-figures needs --suite uat and a complete run (no -k)")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.out.exists():
        print(
            f"refusing to reuse existing evidence directory {args.out}", file=sys.stderr
        )
        return 2
    canaries = Canaries()
    bundle = Bundle(args.out, canaries)
    bundle.write_manifest(
        {
            "commit": git("rev-parse", "HEAD"),
            "tree_dirty": bool(git("status", "--porcelain")),
            "target": "t1-local-binary",
            "suite": args.suite,
            "mode": args.mode,
            "release_ready": args.mode == "release" and not args.keyword,
            "started": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }
    )
    contract = load(QA / "surface.yaml")
    if args.suite == "uat":
        contract.floors = {}
        errors = []
    else:
        errors = check_source(contract, REPO, args.bins / "locksmith")

    plugin = QaPlugin(args.bins, bundle, canaries)
    pytest_args = [
        "-c",
        str(QA / "pytest.ini"),
        "--rootdir",
        str(QA),
        "-p",
        "no:cacheprovider",
        "-q",
        str(QA / args.suite),
    ]
    if args.keyword:
        pytest_args += ["-k", args.keyword]
    code = pytest.main(pytest_args, plugins=[plugin])
    errors += plugin.errors
    if code not in (pytest.ExitCode.OK, pytest.ExitCode.TESTS_FAILED):
        errors.append(f"pytest exited {int(code)} ({code.name})")

    records = sorted(plugin.records.values(), key=lambda r: r.id)
    try:
        bundle.write_manifest({"binaries": build_info(args.bins)})
    except (OSError, subprocess.CalledProcessError, ValueError) as err:
        errors.append(f"cannot read build identity: {err}")
    cov = coverage(contract, records) if args.suite == "smoke" else {}
    if args.suite == "uat":
        errors += uat.finish(plugin.journeys, args.out, args.keyword)
    passed, reasons = gate(records, contract.floors, args.mode)
    reasons = errors + reasons
    faults = fault_gaps(contract, records) if args.suite == "smoke" else []
    waived = fault_waivers(contract, records) if args.suite == "smoke" else []
    bundle.write_manifest({"fault_only_unexercised": faults, "fault_only_known_gaps": waived})
    if args.mode == "release":
        reasons += [f"surface {gap}" for gap in faults]
        reasons += [
            f"surface {eid} {status}"
            for eid, status in sorted(cov.items())
            if status in (Status.FAIL.value, Status.NOT_EXERCISED.value)
        ]
    counts = {s.value: sum(r.status is s for r in records) for s in Status}
    bundle.write_manifest(
        {
            "finished": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "counts": counts,
        }
    )
    bundle.write_results(records, (passed and not reasons, reasons), cov)
    leaks = scan_bundle(args.out, canaries)
    if leaks:
        reasons = reasons + [f"redaction: {leak}" for leak in leaks]
        bundle.write_results(records, (False, reasons), cov)
    ok = passed and not reasons
    print(f"\nQA {args.mode} gate: {'PASS' if ok else 'FAIL'}  {counts}")
    for reason in reasons:
        print(f"  - {reason}")
    if waived:
        print(f"  fault-only codes under a known gap ({len(waived)}):")
        for line in waived:
            print(f"  - surface {line}")
    if args.publish_figures:
        if ok:
            uat.publish(args.out)
            print(f"published figures to {uat.GUIDE / 'img'}")
        else:
            print("figures not published: the run did not pass")
    print(f"evidence: {args.out}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
