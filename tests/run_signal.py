"""Run the signal characteristic's write handler against host-side GATT fakes."""

from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
HEADERS = (
    "zephyr/devicetree.h",
    "zephyr/bluetooth/conn.h",
    "zephyr/bluetooth/gatt.h",
    "zephyr/bluetooth/uuid.h",
    "zephyr/logging/log.h",
    "zmk/ble.h",
)

with tempfile.TemporaryDirectory() as scratch:
    workspace = Path(scratch)
    for include in HEADERS:
        header = workspace / include
        header.parent.mkdir(parents=True, exist_ok=True)
        header.touch()
    executable = workspace / "test_signal"
    subprocess.run(
        ["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter",
         "-I", str(workspace), "-I", "include", "-I", "src",
         "-include", "tests/signal_fakes.h", "tests/test_signal.c",
         "-o", str(executable)],
        cwd=ROOT,
        check=True,
    )
    subprocess.run([str(executable)], check=True)
