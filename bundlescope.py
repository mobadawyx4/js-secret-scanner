#!/usr/bin/env python3
"""Compatibility shim for js-secret-scanner.

Prefer the new entry point:
    python3 js-secret-scanner.py https://app.example.com --scope scope.txt
    python3 js-secret-scanner.py --ui

Existing bundlescope.py invocations continue to work.
"""
import sys

from bundlescope.cli import main

if __name__ == "__main__":
    sys.exit(main())
