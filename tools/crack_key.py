#!/usr/bin/env python3
"""Recover a Qubo lock's 8-digit comm key, locally, using the ESPHome bridge.

This talks to the ESP32 bridge over the ESPHome native API, presses its read-only "Probe lock"
button a few times to collect encrypted replies and their nonces from the lock, then brute-forces
the 8-digit key against them with the companion crack_key.c (all 100 million candidates, a few
seconds on any x86-64 PC with AES-NI). Nothing is sent to Qubo or anywhere off your network.

Prerequisites:
    pip install aioesphomeapi
    a C compiler (gcc/clang) for the one-time build of crack_key.c

Usage:
    python3 crack_key.py <bridge-ip-or-hostname> <esphome-api-key>

The <esphome-api-key> is the `api.encryption.key` from your secrets.yaml (the same key Home
Assistant uses to talk to the device).
"""
from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
import tempfile

try:
    from aioesphomeapi import APIClient, LogLevel
except ImportError:
    sys.exit("Please run:  pip install aioesphomeapi")

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES_WANTED = 3


async def collect(host: str, api_key: str) -> list[tuple[str, str]]:
    """Press Probe and gather (encrypted_reply_hex, nonce_hex) pairs from the device log."""
    cli = APIClient(host, 6053, None, noise_psk=api_key)
    await cli.connect(login=True)
    entities, _ = await cli.list_entities_services()
    probe = next((e for e in entities if e.object_id.startswith("probe_lock")), None)
    if probe is None:
        await cli.disconnect()
        sys.exit("Could not find the 'Probe lock (read-only)' button on the device.")

    nonces: list[str] = []
    admins: list[str] = []
    done = asyncio.Event()

    def on_log(msg) -> None:
        line = re.sub(r"\x1b\[[0-9;]*m", "", msg.message.decode(errors="replace"))
        if m := re.search(r"SAMPLE_NONCE ([0-9a-f]{8}) battery", line):
            nonces.append(m[1])
        if m := re.search(r"SAMPLE_ADMIN ([0-9a-f]{40})", line):
            admins.append(m[1])
        if len(admins) >= SAMPLES_WANTED or "probe done" in line:
            done.set()

    cli.subscribe_logs(on_log, log_level=LogLevel.LOG_LEVEL_DEBUG)
    await asyncio.sleep(1)
    print("Pressing 'Probe lock (read-only)' and listening for the lock's replies...")
    cli.button_command(probe.key)
    try:
        await asyncio.wait_for(done.wait(), 90)
    except asyncio.TimeoutError:
        pass
    await asyncio.sleep(1)
    await cli.disconnect()

    pairs = list(zip(admins, nonces))
    if len(pairs) < 2:
        sys.exit(
            f"Only collected {len(pairs)} sample(s); need at least 2.\n"
            "Make sure the ESP32 is within good Bluetooth range of the lock and try again."
        )
    return pairs


def build_cracker() -> str:
    """Compile crack_key.c once and return the path to the binary."""
    out = os.path.join(tempfile.gettempdir(), "qubo_crack_key")
    src = os.path.join(HERE, "crack_key.c")
    cc = os.environ.get("CC", "cc")
    cmd = [cc, "-O3", "-maes", "-msse4.1", "-fopenmp", src, "-o", out]
    print("Compiling crack_key.c ...")
    try:
        subprocess.run(cmd, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError) as err:
        sys.exit(
            f"Could not compile crack_key.c ({err}).\n"
            "Install a C compiler (e.g. 'sudo apt install gcc') or build it by hand:\n"
            f"  {' '.join(cmd)}"
        )
    return out


def crack(binary: str, pairs: list[tuple[str, str]]) -> None:
    args = [binary]
    for reply, nonce in pairs:
        args += [reply, nonce]
    print(f"Brute-forcing the key against {len(pairs)} samples (100 million candidates)...")
    result = subprocess.run(args, capture_output=True, text=True)
    keys = re.findall(r"^KEY (\d{8})", result.stdout, re.MULTILINE)
    uniq = sorted(set(keys))
    if not uniq:
        sys.exit("No key found. Collect a couple more samples (run again) and retry.")
    if len(uniq) > 1:
        print("Multiple candidates survived; collect one more sample to narrow it down:")
        for k in uniq:
            print("  ", k)
        return
    key = uniq[0]
    print()
    print("=" * 48)
    print(f"  Your lock's 8-digit key is:  {key}")
    print("=" * 48)
    print()
    print("Put it in firmware/qubo_key.h:")
    print(f'  #define QUBO_KEY "{key}"')
    print("then re-flash the ESP32 (esphome run qubo-lock.yaml).")


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    pairs = asyncio.run(collect(sys.argv[1], sys.argv[2]))
    crack(build_cracker(), pairs)


if __name__ == "__main__":
    main()
