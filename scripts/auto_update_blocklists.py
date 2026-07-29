#!/usr/bin/env python3
import sys
from pathlib import Path

# Ensure project root is on sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.blocklist_manager import (
    apply_blocklist_configuration,
    deploy_current_mode_configuration,
    write_deployment_status,
    clear_blocklist_pending_updates,
)


def main() -> int:
    print("[*] Starting automatic blocklist update")

    result = apply_blocklist_configuration()

    if not result.get("success"):
        message = f"Automatic update failed during generation: {result.get('error', 'Unknown error')}"
        write_deployment_status(
            status="failed",
            domain_count=0,
            message=message,
        )
        print(f"[!] {message}")
        return 1

    deployment_result = deploy_current_mode_configuration()

    if not deployment_result.get("success"):
        message = f"Automatic update generated configuration, but deployment failed: {deployment_result.get('message', 'Unknown error')}"
        write_deployment_status(
            status="warning",
            domain_count=result.get("domain_count", 0),
            message=message,
        )
        print(f"[!] {message}")
        return 1

    message = (
        f"Automatic update completed successfully. "
        f"{result.get('domain_count', 0):,} domains blocked. "
        f"{result.get('loaded_count', 0)} source(s) loaded. "
        f"{result.get('failed_count', 0)} source(s) failed."
    )

    clear_blocklist_pending_updates()

    write_deployment_status(
        status="success",
        domain_count=result.get("domain_count", 0),
        message=message,
    )

    print(f"[+] {message}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
