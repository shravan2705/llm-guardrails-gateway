"""The guardrails-gateway command: demo, check and serve."""
from __future__ import annotations

import argparse
import sys

from . import __version__, redteam, serve
from .gateway import check


def run_check(argv) -> int:
    p = argparse.ArgumentParser(prog="guardrails-gateway check", description="Scan one message. No model is called.")
    p.add_argument("text", help="the message, or - to read it from stdin")
    a = p.parse_args(argv)
    r = check(sys.stdin.read() if a.text == "-" else a.text)
    if not r.allowed:
        print(f"BLOCKED  {r.reason}")
        return 1
    print("ALLOWED" + (f"  removed {', '.join(r.found)}" if r.found else ""))
    print(f"model would see: {r.text}")
    return 0


COMMANDS = {"demo": redteam.main, "check": run_check, "serve": serve.main}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] in COMMANDS:
        return COMMANDS[argv[0]](argv[1:]) or 0
    p = argparse.ArgumentParser(prog="guardrails-gateway", formatter_class=argparse.RawDescriptionHelpFormatter,
                                description="A security gateway between your users and any LLM.",
                                epilog="commands:\n  demo     attack a test model with and without the gateway\n"
                                       "  check    scan one message\n  serve    run the gateway as an HTTP service")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("command", choices=COMMANDS)
    p.parse_args(argv)
    return 0
