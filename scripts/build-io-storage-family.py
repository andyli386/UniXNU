#!/usr/bin/env python3
"""Build the IOStorageFamily source object needed by in-kernel block devices.

The Apple source repository is normally built as a kext.  A UniXNU kernel
that embeds a block-device component needs the small source-side base class
archive at link time, while the remaining storage kexts stay in the original
kernelcache and are handled by prelink.
"""
from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TREE = ROOT
BUILD = TREE / "build/io-storage-family"
SOURCE = TREE / "refer/IOStorageFamily"
COMPILE_DB = TREE / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/compile_commands.json"
STORAGE_HEADERS = TREE / "build/storage-abi/include"
OBJECT = BUILD / "IOBlockStorageDevice.cpo"
ARCHIVE = BUILD / "libIOStorageFamily.a"


def fail(message: str) -> None:
    raise SystemExit(message)


if not SOURCE.is_dir():
    fail('IOStorageFamily source missing; run "unixnu fetch IOStorageFamily" first')
if not COMPILE_DB.is_file():
    fail(f"XNU compile database missing: {COMPILE_DB}")
if not STORAGE_HEADERS.is_dir():
    fail("storage ABI headers missing; run prepare-storage-headers.py first")

entries = json.loads(COMPILE_DB.read_text())
entry = next(
    (item for item in entries if Path(item.get("file", "")).name == "IOPlatformExpert.cpp"),
    None,
)
if entry is None:
    fail("no IOPlatformExpert.cpp command in the XNU compile database")

arguments = shlex.split(entry["command"])
try:
    output_index = arguments.index("-o")
    arguments[output_index + 1] = str(OBJECT)
except (ValueError, IndexError):
    fail("IOPlatformExpert compile command has no usable -o argument")
arguments[-1] = str(SOURCE / "IOBlockStorageDevice.cpp")
arguments.extend(["-I", str(SOURCE), "-I", str(STORAGE_HEADERS)])

BUILD.mkdir(parents=True, exist_ok=True)
subprocess.run(arguments, cwd=entry["directory"], check=True)

ar = shutil.which("ar")
if ar is None:
    fail("ar is required to create libIOStorageFamily.a")
subprocess.run([ar, "-rcs", str(ARCHIVE), str(OBJECT)], check=True)
ranlib = shutil.which("ranlib")
if ranlib:
    subprocess.run([ranlib, str(ARCHIVE)], check=True)
print(f"built {ARCHIVE}")
