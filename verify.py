#!/usr/bin/env python3
"""Zero-dependency standalone verifier for the Sophos Live Pre-Committed PJM UTC Ledger.

Run with standard Python 3 + OpenSSL (no external packages required):
    python3 verify.py
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from zoneinfo import ZoneInfo


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def salted_leaf(bid_bytes: bytes, salt_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(salt_hex) + hashlib.sha256(bid_bytes).digest()).hexdigest()


def parse_tsr(tsr_path: Path) -> tuple[bool, dt.datetime | None, str]:
    res = subprocess.run(
        ["openssl", "ts", "-reply", "-in", str(tsr_path), "-text"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return False, None, ""
    out = res.stdout
    granted = bool(re.search(r"Status:\s*Granted", out))
    gen_time: dt.datetime | None = None
    m_time = re.search(r"Time stamp:\s*([^\n]+)", out)
    if m_time:
        raw = m_time.group(1).strip().replace(" GMT", "+0000")
        for fmt in ("%b %d %H:%M:%S %Y%z", "%b %d %H:%M:%S.%f %Y%z"):
            try:
                gen_time = dt.datetime.strptime(raw, fmt).astimezone(dt.timezone.utc)
                break
            except ValueError:
                continue
    msg_hex = ""
    m_msg = re.search(r"Message data:\s*\n((?:\s+[0-9a-fA-F]{4}\s+-\s+[^\n]+\n?)+)", out)
    if m_msg:
        toks = []
        for line in m_msg.group(1).splitlines():
            ml = re.match(r"\s+[0-9a-fA-F]{4}\s+-\s+([0-9a-fA-F\s-]+?)(?:\s{2,}|$)", line)
            if ml:
                toks.extend(re.findall(r"[0-9a-fA-F]{2}", ml.group(1)))
        msg_hex = "".join(toks).lower()
    return granted, gen_time, msg_hex


def main() -> int:
    base = Path(__file__).resolve().parent
    root = (base / sys.argv[1]).resolve() if len(sys.argv) > 1 else base
    prereg = root / "prereg.json"
    if not prereg.is_file():
        print(f"FAIL: missing {prereg}")
        return 1

    prereg_data = json.loads(prereg.read_text(encoding="utf-8"))
    raw_gate = str(prereg_data.get("gate_closure_local", "11:00:00"))
    gate_hr = int(raw_gate.split(":")[0])
    tz_et = ZoneInfo(str(prereg_data.get("market_tz", "America/New_York")))

    h0 = sha256_bytes(prereg.read_bytes())
    print(f"ISO: {prereg_data.get('iso', 'PJM')} | Gate: Day D-1 {raw_gate} {prereg_data.get('market_tz', 'America/New_York')}")
    print(f"Genesis H0 (prereg.json SHA-256): {h0}")
    expected_prev = h0
    errors: list[str] = []

    commits_dir = root / "commits"
    days = sorted(d for d in commits_dir.iterdir() if d.is_dir() and (d / "commit.json").is_file()) if commits_dir.is_dir() else []
    revealed = 0

    for ddir in days:
        op_day = ddir.name
        cbytes = (ddir / "commit.json").read_bytes()
        csha = sha256_bytes(cbytes)
        cdata = json.loads(cbytes.decode("utf-8"))
        if cdata.get("prev_hash") != expected_prev:
            errors.append(f"{op_day}: broken prev_hash chain")
        expected_prev = csha

        # ISO DAM gate closure: Day D-1 at gate_hr:00:00 America/New_York (DST-safe)
        d_date = dt.date.fromisoformat(op_day) - dt.timedelta(days=1)
        gate_utc = dt.datetime(d_date.year, d_date.month, d_date.day, gate_hr, 0, 0, tzinfo=tz_et).astimezone(dt.timezone.utc)

        valid_tsas = 0
        for tsr in sorted(ddir.glob("commit.*.tsr")):
            granted, gtime, msha = parse_tsr(tsr)
            if granted and gtime is not None and msha == csha and gtime < gate_utc:
                valid_tsas += 1
            else:
                errors.append(f"{op_day}: {tsr.name} failed pre-gate check (gtime={gtime}, gate={gate_utc})")
        if valid_tsas < 2:
            errors.append(f"{op_day}: only {valid_tsas}/2 valid pre-gate RFC 3161 tokens")

        rdir = root / "reveals" / op_day
        if (rdir / "bids.csv").is_file() and (rdir / "salt.txt").is_file():
            revealed += 1
            salt = (rdir / "salt.txt").read_text(encoding="utf-8").strip()
            if salted_leaf((rdir / "bids.csv").read_bytes(), salt) != cdata.get("leaf_hash"):
                errors.append(f"{op_day}: revealed bids.csv + salt mismatch against committed leaf_hash")

    if errors:
        print("FAIL:")
        for e in errors:
            print(" -", e)
        return 1
    print(f"PASS: {len(days)} committed day(s) verified ({revealed} revealed), unbroken chain back to H0.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
