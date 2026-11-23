#!/usr/bin/env python3
"""Launch the XEPTA backend server (isolated project).

Usage:
    python main.py
    python main.py --port 9000 --host 0.0.0.0
    python main.py --mock            # force no-LLM deterministic planning
"""

from __future__ import annotations

import argparse
import os
import sys

from app.server import create_server


def parse_args():
    p = argparse.ArgumentParser(description="XEPTA backend server")
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--mock", action="store_true", help="Clear API key to force offline planning")
    return p.parse_args()


def main():
    args = parse_args()
    if args.host:
        os.environ["XEPTA_HOST"] = args.host
    if args.port:
        os.environ["XEPTA_PORT"] = str(args.port)
    if args.mock:
        os.environ["XEPTA_API_KEY"] = ""
    httpd = create_server()
    host, port = httpd.server_address[:2]
    print(f"XEPTA backend running on http://{host}:{port}", flush=True)
    print("  sandbox_mode:", httpd.state.config.sandbox_mode)
    print("  llm_configured:", bool(httpd.state.config.api_key))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())