#!/usr/bin/env python3
"""BundleScope single-command entry point.

Examples:
    python3 bundlescope.py https://app.example.com --scope scope.txt
    python3 bundlescope.py --ui
"""
import sys

from bundlescope.cli import main

if __name__ == "__main__":
    sys.exit(main())
