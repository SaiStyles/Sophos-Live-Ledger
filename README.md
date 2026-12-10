# Sophos — Cryptographically Verified Live US Wholesale Power Audit Ledger

Append-only, zero-trust pre-gate commitment ledger for **Sophos** quantitative power trading strategies, stamped daily by **4 independent RFC 3161 Timestamp Authorities** (`Sigstore`, `GitHub`, `DigiCert`, `Sectigo`).

## Active Live Book — NYISO (`nyiso/`)
- **Strategy:** Sophos v4 Pure-MIS NYISO Hedged Virtual Spreads + Empirical Shift-Factors (`R^2 = 0.9847`, 60-day half-life, 40 MW/zone cap, 8 corridors across NYISO's directly biddable 11 Load Zones).
- **Live Forward Window:** `2026-12-12` → `2027-03-12` (90 days; daily commitments strictly before `05:00 AM America/New_York` Day D-1 gate closure).
- **Genesis Hash `H0` (`nyiso/prereg.json` SHA-256):** `29c06ae84941664104330120a0ae71f8198b34516146f4a9faf67dabd1aa91d1`
- **Pinned Code Commit (`Sophos`):** `c5c95d5afa0b096bf51a5fbd1b97b61e581b148f`
- **Post-Preregistration Infra/Audit Hardening:** Post-`c5c95d5` commits hardened only the cryptographic verifier (`verify.py`, pinned `tsa_roots/`), daily shell/systemd automation, and DST/month-boundary ingestion hygiene while keeping `nyiso/prereg.json` (`H0`), corridors, features, risk limits, and model logic frozen.

## Zero-Dependency Independent Verification
Anyone can verify the entire hash chain, RFC 3161 pre-gate timestamps, and post-settlement reveals with standard Python 3 + OpenSSL (no external packages):

```bash
python3 verify.py nyiso
```

*(Legacy Day-0 PJM pre-registration at root `prereg.json` is preserved append-only and paused pending re-mapping onto PJM's 47 UTC-eligible `*_RESID_AGG` / hub pnodes.)*
