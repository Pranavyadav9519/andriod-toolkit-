"""Authorized cross-platform desktop agent for DroidCheck Monitor (Windows/Linux/macOS)."""

import argparse
import os
import platform
import shutil
import sys
from typing import Any

import httpx


def collect_host_health() -> dict[str, Any]:
    """Collect non-intrusive host health telemetry using standard library APIs."""
    disk = shutil.disk_usage(os.path.abspath(os.sep))
    storage_free_mb = int(disk.free // (1024 * 1024))
    return {
        "os_version": f"{platform.system()} {platform.release()}",
        "security_patch_level": platform.version()[:32],
        "storage_free_mb": storage_free_mb,
        "connectivity": "online",
    }


def send_checkin(
    server_url: str,
    device_id: str,
    device_token: str,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Send a health check-in payload to the DroidCheck Monitor backend."""
    payload = {"device_id": device_id, **collect_host_health()}
    url = f"{server_url.rstrip('/')}/api/v1/monitoring/checkin"
    headers = {"X-Device-Token": device_token}
    if client is not None:
        resp = client.post(url, json=payload, headers=headers, timeout=10.0)
    else:
        with httpx.Client(timeout=10.0) as http:
            resp = http.post(url, json=payload, headers=headers)
    resp.raise_for_status()
    return resp.json()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DroidCheck Monitor Desktop Agent")
    parser.add_argument("--server", required=True, help="Backend base URL, e.g. http://127.0.0.1:8000")
    parser.add_argument("--device-id", required=True, help="Enrolled device UUID")
    parser.add_argument("--device-token", required=True, help="Per-device authentication token")
    args = parser.parse_args(argv)
    result = send_checkin(args.server, args.device_id, args.device_token)
    print(f"Check-in OK: snapshot_id={result['snapshot_id']} alerts_created={result['alerts_created']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
