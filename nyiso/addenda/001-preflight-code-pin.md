# Addendum 001 — Pre-Day-1 Code Pin, Schema Clarification & Audit Hardening

- **Issued prior to Day-1 Gate Closure:** `2026-12-11` (< `05:00:00 America/New_York` for Operating Day `2026-12-12`)
- **Immutable Genesis Reference (`nyiso/prereg.json` `H0`):** `29c06ae84941664104330120a0ae71f8198b34516146f4a9faf67dabd1aa91d1`
- **Original Pre-Registration SHA:** `c5c95d5afa0b096bf51a5fbd1b97b61e581b148f`
- **Final Pre-Day-1 Running Code SHA (`Sophos` `main`):** `278e8cc4713f3f4300dd92448036712aa4ceee76`

## 1. Pre-Day-1 Diff Summary (`c5c95d5` -> `278e8cc`)
Before Day-1 (`2026-12-12`) execution, independent code and market-rule audits identified and fixed operational and DST edge cases without altering the 8 corridors, 40 MW/zone risk cap, 60-day exponential decay, 3-part LightGBM architecture, or pre-registered stress uplift formula:
1. **DST & boundary causality fixes (`nyiso_virtuals.py`, `nyiso.py`, `nyiso_runner.py`):** Contiguous UTC hourly reindexing + calendar-day `_causal_day_shift` eliminating a 25-hour Fall-Back (`2026-11-01`) hour-23 `shift(24)` leak; tz-naive `isolf` `lead_days`; `dart_sp_14d_pos_rate` NaN handling; explicit D-1 DAM / D-2 RT / Day-D `isolf` freshness guard; `op_day` column-0 ordering in `daily_pnl.csv`.
2. **Re-run EXP-03 benchmark on `278e8cc` (387d OOS, `2025-11-15 -> 2026-12-09`):** `+$287,709` (`+$4.42/MWh` net), Sharpe `+2.33` (ex-Best `+2.20`, ex-Top-3 `+1.87`), Max DD `-$30,017`, 70-day Fall 2026 holdout `+$1,678` (`+$1.86/MWh`, Sharpe `+0.73`).
3. **Cryptographic & anti-cherry-picking verifier (`audit.py`, `verify.py`):** Full `openssl ts -verify` signature/chain verification with pinned Sigstore & GitHub roots, SHA-256 signer-cert deduplication, atomic staging commits, mandatory calendar-day commitment completeness, and mandatory post-settlement reveal completeness (`op_day <= today_ET - 2`).

## 2. `bids.csv` Instrument & `max_bid_spread` Clarification
- NYISO has no native atomic spread instrument; virtuals execute as independent Day-Ahead Virtual Supply (VS) and Virtual Load (VL) bids.
- Each committed row in `reveals/<day>/bids.csv` represents **two price-taking Day-Ahead bids**: Virtual Supply at `source` (offered at the market floor) and Virtual Load at `sink` (bid at the market cap).
- The `max_bid_spread=50.0000` column is a legacy `UtcOrder` CSV schema field retained for parser compatibility and is **ignored** by NYISO execution and settlement.

## 3. Uplift & Collateral Disclosure
- Rate Schedule 1 (`2 x $0.1666/MWh` per paired VS+VL spread) reflects per-leg cleared virtual charges under NYISO OATT §6.1.2.4.
- The Virtual Supply uplift term (`$0.45/MWh + 2.5% * max(0, rtm_src - dam_src)`) is retained unchanged from `prereg.json` as a **conservative pre-registered stress proxy** for OATT Attachment T Additional-Resources BPCG uplift (not a tariff formula).
- Gross cross-zone virtual credit requirements (MST Attachment K §26.4.2.6; same-zone netting only) and small-zone market impact are unmodeled in daily P&L and disclosed for institutional capital-cost attribution.
