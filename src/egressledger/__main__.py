"""egressledger command line interface."""
from __future__ import annotations

import argparse

from . import audit_files, passes, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="egressledger", description="agent network egress ledger and allowlist diff")
    p.add_argument("--config", required=True, help="skill/tool config text")
    p.add_argument("--allow", required=True, help="allowed domains, one per line")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low", "info"), default="high")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = audit_files(args.config, args.allow)
    print(render_json(report) if args.format == "json" else render_text(report))
    if report.errors:
        return 2
    return 0 if passes(report, args.fail_on) else 1


if __name__ == "__main__":
    raise SystemExit(main())
