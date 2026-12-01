#!/usr/bin/env python3
"""Unified CLI runner for the Korgan + WADM opaque-box E2E test suite."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SUITE_DIR.parent.parent
PYPROJECT_TOML = SUITE_DIR / "pyproject.toml"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Korgan + WADM E2E opaque-box tests (Tiers 1-4)."
    )
    parser.add_argument(
        "--tier",
        choices=["1", "2", "3", "4", "all"],
        default="all",
        help="Test tier to run (1, 2, 3, 4, or all). Default: all.",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional running WADM base URL (e.g. http://127.0.0.1:8168). Skips self-managed process spawn.",
    )
    parser.add_argument(
        "--wadm-bin",
        default=None,
        help="Path to compiled wadm binary (overrides WADM_BIN auto-detection).",
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="Run 'cargo build --bin wadm' before running tests.",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="Run Chromium Playwright tests in headed mode.",
    )
    parser.add_argument(
        "--junit-xml",
        default=None,
        help="Optional path to write JUnit XML test report.",
    )
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="Only collect tests without executing them.",
    )
    parser.add_argument(
        "pytest_args",
        nargs="*",
        help="Extra arguments forwarded directly to pytest.",
    )
    args, unknown = parser.parse_known_args(argv)
    args.pytest_args = [*unknown, *args.pytest_args]
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    env = os.environ.copy()

    if args.base_url:
        env["WADM_BASE_URL"] = args.base_url.rstrip("/")
    if args.wadm_bin:
        env["WADM_BIN"] = str(Path(args.wadm_bin).resolve())
    if args.headed:
        env["WADM_E2E_HEADED"] = "1"

    if args.build and not args.collect_only:
        print(f"[run_e2e] Building wadm binary in {REPO_ROOT}...", flush=True)
        build_proc = subprocess.run(
            ["cargo", "build", "--bin", "wadm"],
            cwd=str(REPO_ROOT),
            env=env,
        )
        if build_proc.returncode != 0:
            print(f"[run_e2e] cargo build failed with code {build_proc.returncode}", file=sys.stderr)
            return build_proc.returncode

    tiers = ["1", "2", "3", "4"] if args.tier == "all" else [args.tier]

    for tier in tiers:
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(PYPROJECT_TOML),
            "-m",
            f"tier{tier}",
        ]
        if args.collect_only:
            cmd.append("--collect-only")
        if args.junit_xml:
            xml_path = (
                args.junit_xml
                if len(tiers) == 1
                else str(Path(args.junit_xml).with_stem(f"{Path(args.junit_xml).stem}_tier{tier}"))
            )
            cmd.extend(["--junitxml", xml_path])
        cmd.extend(args.pytest_args)

        print(f"[run_e2e] Executing Tier {tier}: {' '.join(cmd)}", flush=True)
        proc = subprocess.run(cmd, cwd=str(SUITE_DIR), env=env)
        if proc.returncode != 0:
            print(f"[run_e2e] Tier {tier} failed with exit code {proc.returncode}", file=sys.stderr)
            return proc.returncode

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
