#!/usr/bin/env python3
"""Collect read-only OEM-unlock diagnostic signals from the exact FNE-NX9.

This tool does not change Android settings, read partition contents, invoke
fastboot, require root, issue futex syscalls, reboot, or write to the device.
The sys.oem_unlock_allowed property is explicitly advisory, not proof that the
persistent FRP byte was successfully written.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
from pathlib import Path
from typing import Callable, Sequence

EXPECTED_MODEL = "FNE-NX9"
EXPECTED_DEVICE = "HNFNE"
EXPECTED_BUILD = "8.0.0.290C431E4R3P1"
EXPECTED_KERNEL = "5.4.295-qgki-ga2d8945339ca"


def adb_text(args: Sequence[str], runner: Callable = subprocess.run) -> str:
    try:
        result = runner(
            ["adb", *args], capture_output=True, text=True, check=False, timeout=15
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("ADB command unavailable or timed out") from exc
    if result.returncode != 0:
        detail = (result.stderr or "").strip()[:200]
        raise RuntimeError(f"ADB read-only command failed: {' '.join(args)}; {detail}")
    return (result.stdout or "").strip()


def normalized_property_flag(value: str) -> str:
    if value == "1":
        return "true"
    if value == "0":
        return "false"
    if not value:
        return "unset_or_empty"
    return "other_value"


def collect(runner: Callable = subprocess.run) -> dict:
    state = adb_text(["get-state"], runner)
    if state != "device":
        raise RuntimeError("Exactly one authorized ADB device must be online")

    # Verify the exact target before attributing any further observations to it.
    model = adb_text(["shell", "getprop", "ro.product.model"], runner)
    device = adb_text(["shell", "getprop", "ro.product.device"], runner)
    build = adb_text(["shell", "getprop", "ro.build.version.incremental"], runner)
    kernel = adb_text(["shell", "uname", "-r"], runner)
    observed_identity = (model, device, build, kernel)
    expected_identity = (EXPECTED_MODEL, EXPECTED_DEVICE, EXPECTED_BUILD, EXPECTED_KERNEL)
    if observed_identity != expected_identity:
        raise RuntimeError(
            "Refusing to attribute observations to stock FNE-NX9 C431: "
            "model/device/build/kernel mismatch"
        )

    # Never emit the raw ro.frp.pst value: it may disclose a device partition path.
    frp_path_value = adb_text(["shell", "getprop", "ro.frp.pst"], runner)
    sys_oem_unlock = adb_text(["shell", "getprop", "sys.oem_unlock_allowed"], runner)
    oem_supported = adb_text(["shell", "getprop", "ro.oem_unlock_supported"], runner)
    flash_locked = adb_text(["shell", "getprop", "ro.boot.flash.locked"], runner)
    verified_boot = adb_text(["shell", "getprop", "ro.boot.verifiedbootstate"], runner)
    vbmeta_state = adb_text(["shell", "getprop", "ro.boot.vbmeta.device_state"], runner)

    return {
        "schema_version": 1,
        "captured_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "target": {
            "model": model,
            "device": device,
            "build_incremental": build,
            "kernel_release": kernel,
        },
        "read_only_device_operations": True,
        "device_writes": 0,
        "root_required": False,
        "futex_calls": 0,
        "fastboot_commands": 0,
        "signals": {
            "frp_service_partition_configured": bool(frp_path_value),
            "sys_oem_unlock_allowed_property": normalized_property_flag(sys_oem_unlock),
            "ro_oem_unlock_supported_property": normalized_property_flag(oem_supported),
            "ro_boot_flash_locked": flash_locked or "unset_or_empty",
            "ro_boot_verifiedbootstate": verified_boot or "unset_or_empty",
            "ro_boot_vbmeta_device_state": vbmeta_state or "unset_or_empty",
        },
        "limitations": [
            "The raw ro.frp.pst partition path was intentionally not retained.",
            "sys.oem_unlock_allowed is advisory and does not prove the persistent FRP byte was written.",
            "This tool does not read FRP, OEMINFO, devinfo, RPMB, or any partition contents.",
            "This tool does not inspect the Developer Options UI or call privileged OemLock/PersistentDataBlock APIs.",
            "A positive OEM-unlock permission signal is not proof of a successful fastboot unlock or persistent UNLOCKED state.",
        ],
        "interpretation": "READ_ONLY_DIAGNOSTIC_ONLY_NOT_UNLOCK_PROOF",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("HONOR70_OEM_UNLOCK_SIGNALS_READONLY.json"),
        help="Local output file; no device-side file is created.",
    )
    args = parser.parse_args()
    report = collect()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Saved local read-only OEM-unlock diagnostic:", args.out)
    print("No phone settings, partitions, or bootloader state were modified.")


if __name__ == "__main__":
    main()
