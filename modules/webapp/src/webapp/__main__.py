"""python -m webapp [--port N]  ->  http://127.0.0.1:N (default 5000)."""

from __future__ import annotations

import argparse

from webapp import create_app
from webapp.settings import BIND_HOST, DEFAULT_PORT, default_settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="webapp", description="Local web UI (127.0.0.1 only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("port must be 1024-65535")
    # BIND_HOST is the constant 127.0.0.1; there is no option to listen elsewhere.
    assert BIND_HOST == "127.0.0.1"
    app = create_app(default_settings(port=args.port))
    print(
        f"webapp listening on {BIND_HOST}:{args.port} only (loopback; not reachable from other machines)\n"
        f"open http://{BIND_HOST}:{args.port}",
        flush=True,
    )
    app.run(host=BIND_HOST, port=args.port, debug=False, threaded=True, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
