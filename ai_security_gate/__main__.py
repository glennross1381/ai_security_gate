"""Module entrypoint for `python -m ai_security_gate`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
