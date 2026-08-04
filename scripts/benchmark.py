#!/usr/bin/env python3
"""
Latency / throughput benchmark for the ZTAC enforcement chain.

Measures request latency along two paths against a running stack:

  * "direct"        — straight to the protected service (127.0.0.1:8000),
                      presenting the internal gateway secret, with NO Envoy
                      PEP and NO OPA PDP in the path. This is the bare-service
                      baseline.
  * "through-chain" — through the Envoy ingress (127.0.0.1:8080) with a valid
                      Keycloak bearer token, exercising the full
                      Envoy -> gateway -> OPA -> service path per request.

For each path and each concurrency level it fires a fixed number of requests
from a thread pool and reports average latency, p99 latency, throughput and
error rate. The meaningful figure is the delta between the two paths: the price
of enforcement.

Usage:
    # Bring the stack up first (scripts/bootstrap.sh), then:
    set -a; source .env; set +a
    python3 scripts/benchmark.py
    python3 scripts/benchmark.py --json docs/benchmark-results.json

Only the Python standard library is used so the script runs anywhere the stack
runs, with no extra dependencies.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

KEYCLOAK_URL = os.getenv("KEYCLOAK_URL", "http://localhost:8180")
ENVOY_URL = os.getenv("ENVOY_URL", "http://localhost:8080")
SERVICE_URL = os.getenv("SERVICE_URL", "http://localhost:8000")
REALM = os.getenv("KEYCLOAK_REALM", "ztac")
CLIENT_ID = os.getenv("KEYCLOAK_CLI_CLIENT_ID", "ztac-cli")
USERNAME = os.getenv("BENCH_USER", "bob")
PASSWORD = os.getenv("BENCH_PASS", "bob123")
RESOURCE = "/api/data/reports"
GATEWAY_SECRET = os.getenv("INTERNAL_GATEWAY_SECRET", "")

# (concurrency, total_requests) work points.
WORK_POINTS = [(1, 200), (10, 300), (50, 500)]
TIMEOUT = 30.0


def get_token() -> str:
    """Acquire an analyst access token from Keycloak."""
    data = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "username": USERNAME,
            "password": PASSWORD,
        }
    ).encode()
    url = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/token"
    with urllib.request.urlopen(url, data=data, timeout=TIMEOUT) as resp:
        return json.loads(resp.read())["access_token"]


def make_request(url: str, headers: dict) -> tuple[float, bool]:
    """Issue one GET; return (elapsed_seconds, ok). ok == HTTP 200."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            resp.read()
            ok = resp.status == 200
    except urllib.error.HTTPError as exc:
        ok = exc.code == 200
    except Exception:
        ok = False
    return time.perf_counter() - start, ok


def run_point(label: str, url: str, headers: dict, concurrency: int, total: int) -> dict:
    """Fire `total` requests at `concurrency` and summarise latency."""
    latencies: list[float] = []
    errors = 0
    wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(make_request, url, headers) for _ in range(total)]
        for fut in futures:
            elapsed, ok = fut.result()
            latencies.append(elapsed * 1000.0)  # ms
            if not ok:
                errors += 1
    wall = time.perf_counter() - wall_start
    latencies.sort()
    p99_index = max(0, int(round(0.99 * len(latencies))) - 1)
    return {
        "path": label,
        "concurrency": concurrency,
        "requests": total,
        "avg_ms": round(statistics.fmean(latencies), 1),
        "p99_ms": round(latencies[p99_index], 1),
        "req_per_s": round(total / wall, 1),
        "error_pct": round(100.0 * errors / total, 2),
    }


def warmup(url: str, headers: dict, n: int = 20) -> None:
    for _ in range(n):
        make_request(url, headers)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", help="write raw results to this path")
    args = parser.parse_args()

    if not GATEWAY_SECRET:
        print("ERROR: INTERNAL_GATEWAY_SECRET is not set. Run 'set -a; source .env; set +a' first.", file=sys.stderr)
        return 2

    token = get_token()

    direct_url = f"{SERVICE_URL}{RESOURCE}"
    direct_headers = {
        "x-ztac-gateway-auth": GATEWAY_SECRET,
        "x-auth-user": USERNAME,
        "x-auth-roles": '["analyst"]',
        "x-device-trust": "managed",
    }
    chain_url = f"{ENVOY_URL}{RESOURCE}"
    chain_headers = {
        "Authorization": f"Bearer {token}",
        "x-device-trust": "managed",
    }

    print("Warming up...", file=sys.stderr)
    warmup(direct_url, direct_headers)
    warmup(chain_url, chain_headers)

    results = []
    header = f"{'Path':<22}{'Conc':>5}{'Reqs':>7}{'Avg ms':>9}{'P99 ms':>9}{'Req/s':>8}{'Err%':>7}"
    print(header)
    print("-" * len(header))
    for concurrency, total in WORK_POINTS:
        for label, url, headers in (
            ("Direct (no PEP/PDP)", direct_url, direct_headers),
            ("Through-chain", chain_url, chain_headers),
        ):
            row = run_point(label, url, headers, concurrency, total)
            results.append(row)
            print(
                f"{row['path']:<22}{row['concurrency']:>5}{row['requests']:>7}"
                f"{row['avg_ms']:>9}{row['p99_ms']:>9}{row['req_per_s']:>8}{row['error_pct']:>7}"
            )

    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"work_points": WORK_POINTS, "results": results}, fh, indent=2)
        print(f"\nRaw results written to {args.json}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
