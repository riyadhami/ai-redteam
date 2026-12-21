"""action-warden check rules.yaml            is the file valid?
action-warden explain rules.yaml TOOL ...  what would happen, and why?"""
from __future__ import annotations

import argparse
import json
import sys

from .policy import Policy, PolicyError


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="action-warden", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="validate a rules file")
    p.add_argument("file")
    p = sub.add_parser("explain", help="show how one action would be decided (limits are treated as unused)")
    p.add_argument("file")
    p.add_argument("tool")
    p.add_argument("--args", default="{}", help='JSON, e.g. \'{"amount": 20}\'')
    p.add_argument("--user", default='{"id": "test"}', help='JSON, e.g. \'{"id": "u1", "role": "support"}\'')
    p.add_argument("--facts", default="{}", help='JSON, e.g. \'{"order": {"total": 80}}\'')
    a = ap.parse_args(argv)
    try:
        policy = Policy.from_file(a.file)
        if a.cmd == "check":
            for w in policy.warnings():
                print("warning:", w)
            print(f"ok: {len(policy.tools)} tools, {sum(len(t.rules) for t in policy.tools.values())} rules")
            return 0
        args, user, facts = (json.loads(x) for x in (a.args, a.user, a.facts))
        d = policy.decide(a.tool, args, user, facts)
    except (PolicyError, OSError, json.JSONDecodeError) as e:
        print("error:", e, file=sys.stderr)
        return 2
    print(f"{d.effect.upper()}: {d.reason}")
    for line in d.explanation:
        print("  " + line)
    return 0 if d.effect == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())
