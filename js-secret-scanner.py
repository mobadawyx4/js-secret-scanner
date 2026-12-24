#!/usr/bin/env python3
"""js-secret-scanner main entry point.

Examples:
    python3 js-secret-scanner.py https://app.example.com --scope scope.txt
    python3 js-secret-scanner.py --ui
"""
import sys

from bundlescope.cli import main

if __name__ == "__main__":
    sys.exit(main())
