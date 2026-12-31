"""python -m trapshell serve | practice | dashboard | report | block"""
import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path

from . import analyse, practice
from .ai import Answers
from .dashboard import run as run_dashboard
from .door import House
from .store import Store
from .ssh import serve as ssh
from .telnet import serve as telnet


def plain(value):
    """Attackers can hide commands for your own terminal in what they type."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "\u00b7", str(value))


def house(args):
    answers = None
    if args.model:
        if not os.getenv("TRAP_API_KEY"):
            raise SystemExit("--model needs the environment variable TRAP_API_KEY")
        answers = Answers(args.model)
    return House(Store(args.data), answers)


async def serve(args):
    place = house(args)
    servers = [await telnet(place, args.host, args.telnet), await ssh(place, args.host, args.ssh, args.data.with_suffix(".key"))]
    print(f"Trap open on {args.host}: Telnet {args.telnet}, SSH {args.ssh}. Recording to {args.data}", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        for s in servers:
            s.close()


async def rehearse(args):
    place = house(args)
    async with await telnet(place, "127.0.0.1", 0) as t, await ssh(place, "127.0.0.1", 0, args.data.with_suffix(".key")) as s:
        screens = await practice.everyone(t.sockets[0].getsockname()[1], s.sockets[0].getsockname()[1])
        await asyncio.sleep(0.3)
    print(f"{len(screens)} practice attackers done")


def report(args):
    s = analyse.summary(analyse.study_all(Store(args.data, read_only=True).sessions()))
    if args.json:
        return print(json.dumps(s, indent=1))
    print(f"{s['visits']} visits from {s['addresses']} addresses, {s['inside']} got inside, {s['logins']} logins tried, {s['commands']} commands\n")
    for k, n in s["kinds"].items():
        print(f"{n:>5}  {k}")
    print("\nMITRE ATT&CK")
    for t in s["techniques"]:
        print(f"{t['visits']:>5}  {t['id']:<10} {t['name']}")
    for c in s["campaigns"]:
        print(f"\nsame script {c['pattern']} from {', '.join(map(plain, c['addresses']))}")
    for t in s["stolen"]:
        print(f"\npassword planted for {plain(t['from'])} was used by {plain(t['ip'])} as {plain(t['user'])}")


def main():
    p = argparse.ArgumentParser(prog="trapshell", description=__doc__)
    p.add_argument("command", choices=["serve", "practice", "dashboard", "report", "block"])
    p.add_argument("--data", type=Path, default=Path("trap.db"))
    p.add_argument("--host", default="127.0.0.1", help="0.0.0.0 opens the trap to everybody: only on a separate machine")
    p.add_argument("--telnet", type=int, default=2323)
    p.add_argument("--ssh", type=int, default=2222)
    p.add_argument("--port", type=int, default=8800, help="dashboard, always on this computer only")
    p.add_argument("--model", help="lets a model answer unknown commands, for example openai/gpt-oss-120b (needs TRAP_API_KEY)")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if args.command in ("dashboard", "report", "block") and not args.data.exists():
        raise SystemExit(f"{args.data} does not exist yet, start with: python -m trapshell practice")
    if args.command == "report":
        report(args)
    elif args.command == "block":
        print("\n".join(analyse.blocklist(analyse.study_all(Store(args.data, read_only=True).sessions()))))
    elif args.command == "dashboard":
        run_dashboard(args.data, args.port)
    else:
        try:
            asyncio.run(serve(args) if args.command == "serve" else rehearse(args))
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
