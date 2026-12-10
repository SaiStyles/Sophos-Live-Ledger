# Sophos — Live Pre-Committed PJM Up-To-Congestion (UTC) Audit Ledger

Public, cryptographically verifiable forward paper-trading ledger for **Sophos v3C** (Native PJM Up-To-Congestion physical congestion engine).

## How to Independently Verify (Zero Trust)
Requires only Python 3.9+ and `openssl` (no third-party packages):
```bash
python3 verify.py
```

## Protocol
1. **Day-0 Pre-Registration (`prereg.json`):** Locks strategy spec, git code SHA, 9-corridor PJM UTC universe, 40 MW per-node net cap, and 2026 PJM stress uplift rules into Genesis Hash `H0` (`prereg_tsa/*.tsr`).
2. **Pre-Gate Daily Commitments (`commits/<YYYY-MM-DD>/`):** Committed daily at **10:45 AM `America/New_York`** (strictly before PJM’s 11:00 AM ET Day-Ahead Market close), hash-chained to the prior day (`prev_hash`) and stamped by **≥2 independent RFC 3161 Timestamp Authorities** (Sigstore, GitHub, DigiCert, Sectigo). Flat days commit an explicit `NO_TRADE` leaf.
3. **Post-Settlement Reveals (`reveals/<YYYY-MM-DD>/`):** Published strictly *after* PJM clears and settles Real-Time LMPs, together with `daily_pnl.csv` and `tearsheet.md`.
