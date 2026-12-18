"""Run the BLE observer against host-side Bluetooth, time and work-queue fakes."""

from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
HEADERS = (
    "zephyr/devicetree.h",
    "zephyr/bluetooth/conn.h",
    "zephyr/bluetooth/gatt.h",
    "zephyr/bluetooth/uuid.h",
    "zephyr/init.h",
    "zephyr/kernel.h",
    "zephyr/logging/log.h",
    "zmk/ble.h",
)

with tempfile.TemporaryDirectory() as scratch:
    workspace = Path(scratch)
    for include in HEADERS:
        header = workspace / include
        header.parent.mkdir(parents=True, exist_ok=True)
        header.touch()
    executable = workspace / "test_ble"
    subprocess.run(
        ["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter",
         "-I", str(workspace), "-I", "include", "-I", "src",
         "-include", "tests/ble_fakes.h", "src/os_detection_ble.c",
         "tests/test_ble.c", "-o", str(executable)],
        cwd=ROOT,
        check=True,
    )
    subprocess.run([str(executable)], check=True)
