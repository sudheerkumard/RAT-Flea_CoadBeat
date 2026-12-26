"""Lightweight load test for CoadBeat.

Usage: python scripts/load_test.py --base http://127.0.0.1:8000 --users 20 --requests 200
"""
from __future__ import annotations

import argparse
import concurrent.futures
import time

import httpx


def worker(base: str, n: int) -> tuple[int, int]:
    ok = 0
    fail = 0
    with httpx.Client(base_url=base, timeout=10) as client:
        for _ in range(n):
            try:
                r = client.get("/health")
                if r.status_code == 200:
                    ok += 1
                else:
                    fail += 1
            except Exception:
                fail += 1
    return ok, fail


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--users", type=int, default=10)
    parser.add_argument("--requests", type=int, default=100)
    args = parser.parse_args()
    per = max(1, args.requests // args.users)
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.users) as pool:
        futures = [pool.submit(worker, args.base, per) for _ in range(args.users)]
        results = [f.result() for f in futures]
    elapsed = time.monotonic() - start
    ok = sum(r[0] for r in results)
    fail = sum(r[1] for r in results)
    total = ok + fail
    print(f"requests={total} ok={ok} fail={fail} elapsed={elapsed:.2f}s rps={total / elapsed:.1f}")


if __name__ == "__main__":
    main()
