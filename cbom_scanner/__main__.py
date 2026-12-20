"""Allow `python -m cbom_scanner`."""

from cbom_scanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
