#!/usr/bin/env python3
"""Zero-dependency standalone verifier for the Sophos Live Pre-Committed Ledger.

Run with standard Python 3 + OpenSSL (no external packages required):
    python3 verify.py nyiso
    python3 verify.py
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from zoneinfo import ZoneInfo

_OPENSSL_MONTHS: dict[str, int] = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def salted_leaf(bid_bytes: bytes, salt_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(salt_hex) + hashlib.sha256(bid_bytes).digest()).hexdigest()


def _parse_openssl_ts(raw_t: str) -> dt.datetime | None:
    m = re.match(
        r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s+(\d{4})\s+(?:GMT|UTC)$",
        raw_t.strip(),
    )
    if not m:
        return None
    mon = _OPENSSL_MONTHS.get(m.group(1))
    if mon is None:
        return None
    frac = (m.group(6) or "")[:6].ljust(6, "0")
    try:
        return dt.datetime(
            int(m.group(7)),
            mon,
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(frac),
            tzinfo=dt.timezone.utc,
        )
    except ValueError:
        return None


def _collect_ca_files(root: Path) -> list[Path]:
    ca_files: list[Path] = []
    sys_ca = Path("/etc/ssl/certs/ca-certificates.crt")
    if sys_ca.is_file():
        ca_files.append(sys_ca)
    seen: set[Path] = set()
    for d in (root / "tsa_roots", root.parent / "tsa_roots"):
        if d.is_dir():
            for p in sorted(d.glob("*.pem")):
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    ca_files.append(rp)
    return ca_files


def verify_tsr_crypto(target_file: Path, tsr_path: Path, ca_files: list[Path]) -> tuple[bool, str]:
    if not ca_files:
        return False, "no CA bundle or pinned tsa_roots/*.pem found"
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".pem", delete=False) as tf:
        bundle_path = Path(tf.name)
        for cf in ca_files:
            data = cf.read_bytes()
            tf.write(data)
            if not data.endswith(b"\n"):
                tf.write(b"\n")
    try:
        res = subprocess.run(
            ["openssl", "ts", "-verify", "-data", str(target_file), "-in", str(tsr_path), "-CAfile", str(bundle_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        ok = res.returncode == 0 and "Verification: OK" in res.stdout
        return ok, "" if ok else (res.stderr.strip() or res.stdout.strip() or "openssl ts -verify failed")
    finally:
        bundle_path.unlink(missing_ok=True)


def _extract_signer_fp(tsr_path: Path) -> str:
    r1 = subprocess.run(["openssl", "ts", "-reply", "-in", str(tsr_path), "-token_out"], capture_output=True, check=False)
    if r1.returncode != 0 or not r1.stdout:
        return ""
    r2 = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-print_certs"], input=r1.stdout, capture_output=True, check=False)
    if r2.returncode != 0 or not r2.stdout:
        return ""
    r3 = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256"], input=r2.stdout, capture_output=True, check=False)
    if r3.returncode != 0:
        return ""
    m = re.search(r"Fingerprint=([0-9A-Fa-f:]+)", r3.stdout.decode("utf-8", errors="ignore"))
    return m.group(1).lower() if m else ""


def parse_tsr(tsr_path: Path) -> tuple[bool, dt.datetime | None, str, str, str]:
    res = subprocess.run(
        ["openssl", "ts", "-reply", "-in", str(tsr_path), "-text"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return False, None, "", "", ""
    out = res.stdout
    granted = bool(re.search(r"Status:\s*Granted", out))
    m_alg = re.search(r"Hash Algorithm:\s*([^\s\n]+)", out)
    hash_alg = m_alg.group(1).strip().lower() if m_alg else ""
    m_time = re.search(r"Time stamp:\s*([^\n]+)", out)
    gen_time = _parse_openssl_ts(m_time.group(1)) if m_time else None

    msg_hex = ""
    m_msg = re.search(r"Message data:\s*\n((?:\s+[0-9a-fA-F]{4}\s+-\s+[^\n]+\n?)+)", out)
    if m_msg:
        toks = []
        for line in m_msg.group(1).splitlines():
            ml = re.match(r"\s+[0-9a-fA-F]{4}\s+-\s+([0-9a-fA-F\s-]+?)(?:\s{2,}|$)", line)
            if ml:
                toks.extend(re.findall(r"[0-9a-fA-F]{2}", ml.group(1)))
        msg_hex = "".join(toks).lower()
    signer_fp = _extract_signer_fp(tsr_path)
    return granted, gen_time, msg_hex, hash_alg, signer_fp


def main() -> int:
    base = Path(__file__).resolve().parent
    root = (base / sys.argv[1]).resolve() if len(sys.argv) > 1 else base
    prereg = root / "prereg.json"
    if not prereg.is_file():
        print(f"FAIL: missing {prereg}")
        return 1

    try:
        prereg_data = json.loads(prereg.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"FAIL: invalid prereg.json ({exc})")
        return 1

    raw_gate = str(prereg_data.get("gate_closure_local", "11:00:00")).strip()
    if len(raw_gate.split(":")) == 2:
        raw_gate += ":00"
    gate_t = dt.time.fromisoformat(raw_gate)
    tz_et = ZoneInfo(str(prereg_data.get("market_tz", "America/New_York")))
    expected_iso = str(prereg_data.get("iso", "PJM")).upper()
    ca_files = _collect_ca_files(root)

    h0 = sha256_bytes(prereg.read_bytes())
    print(f"ISO: {expected_iso} | Gate: Day D-1 {raw_gate} {prereg_data.get('market_tz', 'America/New_York')}")
    print(f"Genesis H0 (prereg.json SHA-256): {h0}")
    expected_prev = h0
    errors: list[str] = []

    prereg_tsa_dir = root / "prereg_tsa"
    prereg_tsrs = sorted(prereg_tsa_dir.glob("prereg.*.tsr")) if prereg_tsa_dir.is_dir() else []
    prereg_signers: set[str] = set()
    win_start = prereg_data.get("live_window_start")
    win_cutoff = (
        dt.datetime.combine(dt.date.fromisoformat(str(win_start)), dt.time(0, 0), tzinfo=tz_et).astimezone(dt.timezone.utc)
        if win_start
        else None
    )
    for ptsr in prereg_tsrs:
        granted, gtime, msha, alg, sfp = parse_tsr(ptsr)
        crypto_ok, crypto_err = verify_tsr_crypto(prereg, ptsr, ca_files)
        if not granted or gtime is None or alg != "sha256" or msha != h0 or not crypto_ok:
            errors.append(f"prereg_tsa/{ptsr.name}: verification failed ({crypto_err or 'invalid token/digest'})")
            continue
        if win_cutoff is not None and gtime >= win_cutoff:
            errors.append(f"prereg_tsa/{ptsr.name}: genTime {gtime.isoformat()} >= live_window_start {win_cutoff.isoformat()}")
            continue
        prereg_signers.add(sfp or ptsr.name)
    if len(prereg_signers) < 2:
        errors.append(f"prereg_tsa: only {len(prereg_signers)}/2 distinct verified RFC 3161 tokens")

    commits_dir = root / "commits"
    all_dirs = sorted(d for d in commits_dir.iterdir() if d.is_dir()) if commits_dir.is_dir() else []
    days: list[Path] = []
    for d in all_dirs:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d.name):
            errors.append(f"Invalid commits subdirectory name: {d.name}")
            continue
        if not (d / "commit.json").is_file():
            errors.append(f"{d.name}: missing commit.json")
            continue
        days.append(d)

    now_utc = dt.datetime.now(dt.timezone.utc)
    today_local = now_utc.astimezone(tz_et).date()

    # Anti-cherry-picking completeness check: every window date whose gate has passed MUST be committed
    if prereg_data.get("live_window_start") and prereg_data.get("live_window_end"):
        w_start = dt.date.fromisoformat(str(prereg_data["live_window_start"]))
        w_end = dt.date.fromisoformat(str(prereg_data["live_window_end"]))
        committed_set = {d.name for d in days}
        cur_d = w_start
        while cur_d <= w_end:
            d_str = cur_d.isoformat()
            d_gate = dt.datetime.combine(cur_d - dt.timedelta(days=1), gate_t, tzinfo=tz_et).astimezone(dt.timezone.utc)
            if d_gate < now_utc and d_str not in committed_set:
                errors.append(f"{d_str}: missing required pre-gate commitment (gate {d_gate.isoformat()} passed)")
            cur_d += dt.timedelta(days=1)

    # Verify any TSA-stamped addenda under addenda/*.md
    addenda_dir = root / "addenda"
    if addenda_dir.is_dir():
        for md_file in sorted(addenda_dir.glob("*.md")):
            a_sha = sha256_bytes(md_file.read_bytes())
            a_tsrs = sorted(addenda_dir.glob(f"{md_file.stem}.*.tsr"))
            if not a_tsrs:
                continue
            a_signers: set[str] = set()
            for atsr in a_tsrs:
                granted, gtime, msha, alg, sfp = parse_tsr(atsr)
                crypto_ok, crypto_err = verify_tsr_crypto(md_file, atsr, ca_files)
                if not granted or gtime is None or alg != "sha256" or msha != a_sha or not crypto_ok:
                    errors.append(f"addenda/{atsr.name}: verification failed ({crypto_err or 'invalid token/digest'})")
                    continue
                a_signers.add(sfp or atsr.name)
            if len(a_signers) < 2:
                errors.append(f"addenda/{md_file.name}: only {len(a_signers)}/2 distinct verified TSA tokens")

    revealed = 0
    for ddir in days:
        op_day = ddir.name
        cpath = ddir / "commit.json"
        cbytes = cpath.read_bytes()
        csha = sha256_bytes(cbytes)
        try:
            cdata = json.loads(cbytes.decode("utf-8"))
        except Exception as exc:
            errors.append(f"{op_day}: invalid commit.json ({exc})")
            continue

        if cdata.get("operating_day") != op_day:
            errors.append(f"{op_day}: payload operating_day '{cdata.get('operating_day')}' != dir '{op_day}'")
        if str(cdata.get("iso", "")).upper() != expected_iso:
            errors.append(f"{op_day}: payload iso '{cdata.get('iso')}' != prereg '{expected_iso}'")

        if cdata.get("prev_hash") != expected_prev:
            errors.append(f"{op_day}: broken prev_hash chain")
        expected_prev = csha

        d_date = dt.date.fromisoformat(op_day) - dt.timedelta(days=1)
        gate_utc = dt.datetime.combine(d_date, gate_t, tzinfo=tz_et).astimezone(dt.timezone.utc)

        valid_signers: set[str] = set()
        for tsr in sorted(ddir.glob("commit.*.tsr")):
            granted, gtime, msha, alg, sfp = parse_tsr(tsr)
            if not granted or gtime is None or alg != "sha256" or msha != csha:
                errors.append(f"{op_day}: {tsr.name} invalid token/alg/SHA-256")
                continue
            crypto_ok, crypto_err = verify_tsr_crypto(cpath, tsr, ca_files)
            if not crypto_ok:
                errors.append(f"{op_day}: {tsr.name} cryptographic verify failed ({crypto_err})")
                continue
            if gtime < gate_utc:
                valid_signers.add(sfp or tsr.name)
        if len(valid_signers) < 2:
            errors.append(f"{op_day}: only {len(valid_signers)}/2 distinct valid pre-gate RFC 3161 tokens")

        rdir = root / "reveals" / op_day
        has_bids = (rdir / "bids.csv").is_file()
        has_salt = (rdir / "salt.txt").is_file()
        if has_bids != has_salt:
            errors.append(f"{op_day}: partial reveal directory (bids.csv={has_bids}, salt.txt={has_salt})")
        elif not has_bids and not has_salt:
            if dt.date.fromisoformat(op_day) <= today_local - dt.timedelta(days=2):
                errors.append(f"{op_day}: missing required post-settlement reveal (op_day <= {today_local - dt.timedelta(days=2)})")
        elif has_bids and has_salt:
            revealed += 1
            salt = (rdir / "salt.txt").read_text(encoding="utf-8").strip()
            if not re.fullmatch(r"[0-9a-fA-F]{64}", salt):
                errors.append(f"{op_day}: invalid salt format")
                continue
            bid_bytes = (rdir / "bids.csv").read_bytes()
            if salted_leaf(bid_bytes, salt) != cdata.get("leaf_hash"):
                errors.append(f"{op_day}: revealed bids.csv + salt mismatch against committed leaf_hash")
            else:
                text = bid_bytes.decode("utf-8", errors="replace").strip()
                if text.startswith("NO_TRADE"):
                    n_orders = 0
                    if f"operating_day={op_day}" not in text:
                        errors.append(f"{op_day}: NO_TRADE reveal operating_day mismatch")
                else:
                    order_lines = [ln for ln in text.splitlines()[1:] if ln.strip()]
                    n_orders = len(order_lines)
                    for ln in order_lines:
                        if not ln.startswith(f"{op_day},"):
                            errors.append(f"{op_day}: revealed bids.csv row operating_day mismatch")
                            break
                if cdata.get("n_orders") is not None and n_orders != int(cdata["n_orders"]):
                    errors.append(f"{op_day}: revealed n_orders={n_orders} != committed {cdata.get('n_orders')}")
                if cdata.get("is_no_trade") is not None and (n_orders == 0) != bool(cdata["is_no_trade"]):
                    errors.append(f"{op_day}: revealed is_no_trade mismatch")

    if errors:
        print("FAIL:")
        for e in errors:
            print(" -", e)
        return 1
    print(f"PASS: {len(days)} committed day(s) verified ({revealed} revealed), unbroken chain back to H0.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
