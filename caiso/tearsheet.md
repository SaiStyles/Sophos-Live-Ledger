# Sophos CAISO Live 4h Physical BESS Track Record (Pure FMM)

- **Asset:** `100 MW / 400 MWh` LFP (`86%` RTE, `5–95%` SoC, `$15/MWh` wear, `1.5 cyc/day` cap)
- **Execution:** Official CAISO OASIS 15-min FMM (`PRC_RTPD_LMP` v3), strict `T-75m` lock-time SoC, Zero-ML Cycle-Cap Analytical SDP (pre-committed `<= 22:45 PT` Day D-1)
- **Settled Calendar Days:** `13` (`2026-12-12` -> `2026-12-24`, `UNSCORED=0`)
- **Settle Code SHA:** `f43098aaead77d7a9cd3f49c6e8d65035804065e`

## Window-Level Cumulative Hub Summary (Continuous SoC vs. Multi-Day HiGHS MILP Oracle)
| Hub | Gross-of-GMC Net PnL | `$/kW-mo` | **MTM-Adj % of Oracle** (Raw %) | After `$0.50/MWh` GMC | Window Oracle `$/kW-mo` | Avg Cyc/d | End SoC | Inv MTM |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `TH_NP15_GEN-APND` | `$6,610` | `$0.155` | **`25.70%`** (`14.99%`) | `$0.105` (`20.89%` MTM) | `$1.032` | `0.361` | `91.9%` | `$+4,720` |
| `TH_SP15_GEN-APND` | `$73,744` | `$1.727` | **`52.18%`** (`50.10%`) | `$1.629` (`49.35%` MTM) | `$3.446` | `0.722` | `95.0%` | `$+3,061` |

> Note: **MTM-Adj % of Oracle** adds asymmetric physical liquidation/replenishment `inv_mtm_$` (`delta_e * eta_d * max(0, mean_FMM - wear)` on surplus, `(delta_e / eta_c) * mean_FMM` on deficit) so terminal SoC differences against the terminal-SoC-constrained MILP Oracle never inflate short-window capture >100% (F-C2). Per-day rows in `daily_pnl.csv` carry each day's exact `fmm_sha256` price vintage hash.

## Verification
```bash
python3 verify.py caiso
```
