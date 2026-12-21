"""Entry point: python -m threat_intel_hub <command> ..."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
