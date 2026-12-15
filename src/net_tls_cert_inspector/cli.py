"""CLI for net-tls-cert-inspector."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .core import inspect_file


def build_parser():
    p = argparse.ArgumentParser(
        prog="net-tls-cert-inspector", description="Inspect X.509 PEM certificates."
    )
    p.add_argument("cert", type=Path)
    p.add_argument("--now", default=None, help="ISO datetime to evaluate expiry against")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-expired", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        now = None
        if args.now:
            now = datetime.fromisoformat(args.now.replace("Z", "+00:00"))
            if now.tzinfo is None:
                now = now.replace(tzinfo=UTC)
        chain = inspect_file(args.cert, now=now)
        if args.json:
            print(json.dumps(chain, indent=2))
        else:
            for cert in chain:
                print(f"subject={cert['subject']} issuer={cert['issuer']}")
                print(
                    f"  valid {cert['not_before']} .. {cert['not_after']} "
                    f"status={cert['status']} days={cert['days_remaining']}"
                )
                print(f"  SAN={cert['san']} key={cert['key']} ca={cert['is_ca']}")
        expired = any(c["status"] == "expired" for c in chain)
        return 1 if args.fail_on_expired and expired else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
