#!/usr/bin/env python3
"""Portable Diranalyser entry point; safe to import in spawned workers."""

import os
import sys

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

if __name__ == "__main__":
    import multiprocessing

    multiprocessing.freeze_support()
    from diranalyser_core.cli import main

    raise SystemExit(main())
