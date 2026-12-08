"""Command line entry point.

    python -m threatmonitor serve [--host 127.0.0.1] [--port 8000]
    python -m threatmonitor scan            # run one scan now and exit
"""
from __future__ import annotations

import argparse
import json
import logging


def main() -> None:
    parser = argparse.ArgumentParser(prog="threatmonitor")
    sub = parser.add_subparsers(dest="cmd")
    serve = sub.add_parser("serve", help="run the web front end and background scanner")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    sub.add_parser("scan", help="run a single scan and exit")
    args = parser.parse_args()

    if args.cmd == "scan":
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        from .db import init_db
        from .scanner import run_scan

        init_db()
        print(json.dumps(run_scan("cli"), indent=2))
    else:
        import uvicorn

        uvicorn.run("threatmonitor.app:app", host=getattr(args, "host", "127.0.0.1"),
                    port=getattr(args, "port", 8000))


if __name__ == "__main__":
    main()
