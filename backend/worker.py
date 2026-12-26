"""Run the CoadBeat background job worker.

Usage: python worker.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from app.database import SessionLocal
from app.services.jobs import worker_loop


def main() -> None:
    worker_loop(SessionLocal, poll_seconds=2.0)


if __name__ == "__main__":
    main()
