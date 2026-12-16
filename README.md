# Sophos — Cryptographically Verified Live US Wholesale Power Audit Ledger

[![Cryptographic Ledger Verification](https://github.com/SaiStyles/Sophos-Live-Ledger/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/SaiStyles/Sophos-Live-Ledger/actions/workflows/verify.yml)

Append-only, zero-trust pre-gate commitment ledger for **Sophos** quantitative power trading & physical BESS bidding engines, stamped daily by **4 independent pinned RFC 3161 Timestamp Authorities** (`DigiCert`, `Sectigo`, `GitHub`, `Sigstore`) plus best-effort Bitcoin **OpenTimestamps** (`.ots`) anchoring.

## Active Live Book 1 — CAISO 4h Physical BESS (`caiso/`)
- **Strategy:** Sophos Pure-Physics Hourly Cycle-Cap Analytical SDP (Zero-ML, Pure 15-min FMM physical dispatch, `100 MW / 400 MWh` 4h LFP, `86%` RTE, `5–95%` SoC, `$15/MWh` discharge wear, `1.5 cyc/day` cap, strict `T-75m` lock-time SoC, hubs `TH_SP15_GEN-APND` & `TH_NP15_GEN-APND`).
- **Live Forward Window:** `2026-12-12` → `2027-03-12` (90 days; daily commitments strictly before `22:45:00 America/Los_Angeles` Day D-1 gate closure).
- **Genesis Hash `H0` (`caiso/prereg.json` SHA-256):** `81e750d9c94f789f27222205aaf65cb7dda9568970cf83d77e2174741e54a7ec`
- **Day-0 Pinned Code Commit (`caiso-live-v1`):** `cf55aecdbdcf6a94a3389ceee9d31555f014a929`
- **Operational Addendum 001 (4× TSA stamped before Day-3 gate, zero model change):** [caiso/addenda/001-ops-and-verifier-hardening.md](caiso/addenda/001-ops-and-verifier-hardening.md) — pins `caiso-live-v2` (`df9844c698a68c4f15f394503919ccec608d25a8`), adds OASIS XML-in-CSV retry, cross-day policy overwrite rejection, MTM-adjusted capture %, window-end clamp, and hardcoded TSA root pinning.
- **Operational Addendum 002 (4× TSA stamped before Day-3 gate, zero model change):** [caiso/addenda/002-final-audit-polish.md](caiso/addenda/002-final-audit-polish.md) — pins `caiso-live-v3` (`f43098aaead77d7a9cd3f49c6e8d65035804065e`), adds CMS-only RFC 3161 verification, asymmetric inventory MTM (`<= 100%` Oracle invariant), strict OASIS `<ERR_CODE>1001` & `BadZipFile` retries, fallback HTTP budget, `-$150/MWh` floor clearing, and safe settle git pathspecs.

## Active Live Book 2 — NYISO Hedged Virtual Spreads (`nyiso/`)
- **Strategy:** Sophos v4 Pure-MIS NYISO Hedged Virtual Spreads + Empirical Shift-Factors (`R^2 = 0.9847`, 60-day half-life, `40 MW/zone` net cap, 8 corridors across NYISO's directly biddable 11 Load Zones).
- **Live Forward Window:** `2026-12-12` → `2027-03-12` (90 days; daily commitments strictly before `05:00:00 America/New_York` Day D-1 gate closure).
- **Genesis Hash `H0` (`nyiso/prereg.json` SHA-256):** `29c06ae84941664104330120a0ae71f8198b34516146f4a9faf67dabd1aa91d1`
- **Day-0 Pinned Code Commit:** `c5c95d5afa0b096bf51a5fbd1b97b61e581b148f`
- **Pre-Day-1 Addendum 001 (4× TSA stamped before Day-1 gate):** [nyiso/addenda/001-preflight-code-pin.md](nyiso/addenda/001-preflight-code-pin.md) — pins `278e8cc4713f3f4300dd92448036712aa4ceee76`, DST fixes, and `max_bid_spread` schema clarification.
- **Operational Addendum 002 (4× TSA stamped before Day-3 gate, zero model change):** [nyiso/addenda/002-ops-and-verifier-hardening.md](nyiso/addenda/002-ops-and-verifier-hardening.md) — pins `87e011c7924fb3f315399c9db943ae73986398c0`, adds pre-gate `NO_TRADE` fallback, reveals-before-settle ordering, atomic/completeness-checked caches, and hardcoded TSA root pinning.
- **Operational Addendum 003 (4× TSA stamped before Day-3 gate, zero model change):** [nyiso/addenda/003-final-audit-polish.md](nyiso/addenda/003-final-audit-polish.md) — pins `f6eddbd06cef9387b5ef1b088978339ca3dd547a`, adds CMS-only RFC 3161 verification, `H0`-bound addendum & strict `daily_pnl.csv` checks, NYISO settlement leaf-hash/window verification, fallback HTTP budget, and safe settle git pathspecs.

## Zero-Dependency Independent Verification
Anyone on Linux, macOS, or Windows can verify all active ledgers (Genesis `H0`, unbroken hash chain, hardcoded public TSA root chains with `-attime` verification, time-bounded code-SHA pinning, calendar completeness, and strict reveal schemas) with standard Python 3 + OpenSSL — **zero external packages, zero trust in ledger-shipped `.pem` files**:

```bash
python3 verify.py          # verifies both active live ledgers (nyiso/ and caiso/)
python3 verify.py caiso    # verifies CAISO 4h BESS ledger only
python3 verify.py nyiso    # verifies NYISO Virtuals ledger only
```

## Legacy Pre-Day-1 Aborted Pre-Registration (`prereg.json` — PJM)
The root `prereg.json` (`2026-12-11` PJM UTC pre-registration) is preserved append-only for full transparency: it was **aborted prior to Day-1 execution (0 commitments, 0 trades)** after GridStatus.io's free-tier monthly row cap blocked daily automated pulls (and pending re-mapping onto PJM's 47 UTC-eligible `*_RESID_AGG` / hub pnodes). It can still be inspected explicitly via `python3 verify.py pjm`.
