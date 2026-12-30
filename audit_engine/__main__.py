"""CLI entry point: `python -m audit_engine <file_or_dir> [options]`."""

from .pipeline import main

if __name__ == "__main__":
    raise SystemExit(main())
