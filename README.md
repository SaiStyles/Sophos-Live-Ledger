<div align="center">
  <h1>Sophos Live Audit Ledger</h1>
  <p>Cryptographically pre-committed live forward track record for US wholesale power markets (CAISO &amp; NYISO)</p>

  <a href="https://saistyles.github.io/sophos-terminal/">
    <img src="https://img.shields.io/badge/Open_Live_Glass--Box_Terminal-saistyles.github.io-22c55e?style=for-the-badge&logo=githubpages&logoColor=white" alt="Open Live Glass-Box Terminal" />
  </a>

  <br /><br />

  <a href="https://github.com/SaiStyles/Sophos-Live-Ledger/actions/workflows/verify.yml">
    <img src="https://github.com/SaiStyles/Sophos-Live-Ledger/actions/workflows/verify.yml/badge.svg?branch=main" alt="Cryptographic Ledger Verification" />
  </a>
  <img src="https://img.shields.io/badge/Timestamps-4x_RFC_3161_TSA_%2B_Bitcoin_.ots-3b82f6?style=flat-square" alt="4x RFC 3161 TSA plus Bitcoin OpenTimestamps" />
  <img src="https://img.shields.io/badge/Window-2026--12--12_to_2027--03--12_(91d)-8b5cf6?style=flat-square" alt="91-day forward window" />
  <img src="https://img.shields.io/badge/Verifier-Python_3_%2B_OpenSSL_3_(Zero_Deps)-10b981?style=flat-square" alt="Zero-dependency verifier" />
</div>

<br />

This repository holds an append-only, zero-trust forward trading ledger for **Sophos** quantitative power engines. Every operating day, each strategy hashes its bid policy with a random 32-byte salt and timestamps the commitment before ISO market gate closure using four independent RFC 3161 Timestamp Authorities (`DigiCert`, `Sectigo`, `GitHub`, `Sigstore`) plus best-effort Bitcoin OpenTimestamps (`.ots`) proofs. Bids remain private until official ISO prices publish, then get revealed and verified against their pre-gate hashes.

> [!TIP]
> Want equity curves, daily settlement tables, and one-click browser SHA-256 verification without cloning the repo? Open the live viewer at **[saistyles.github.io/sophos-terminal](https://saistyles.github.io/sophos-terminal/)**.

## How daily cryptographic verification works

```mermaid
flowchart LR
    A["1. Pre-Gate Commit<br/>Salted SHA-256 of bids.csv<br/>chained to prev_hash / H0"] -->|before ISO gate| B["2. 4x RFC 3161 TSA<br/>DigiCert · Sectigo<br/>GitHub · Sigstore + .ots"]
    B -->|market runs| C["3. Official ISO Settlement<br/>CAISO OASIS 15m FMM<br/>NYISO MIS LBMP"]
    C -->|day settles| D["4. Post-Settlement Reveal<br/>Publish bids.csv + salt.txt<br/>Update daily_pnl.csv"]
    D --> E["5. Independent Audit<br/>python3 verify.py<br/>OpenSSL 3 CMS roots"]

    style A fill:#0f2537,stroke:#38bdf8,color:#e0f2fe
    style B fill:#1e1b38,stroke:#818cf8,color:#e0e7ff
    style C fill:#271d0e,stroke:#f59e0b,color:#fef3c7
    style D fill:#0c261d,stroke:#22c55e,color:#dcfce7
    style E fill:#0d281f,stroke:#10b981,color:#d1fae5
```

## Active live books

Both books run hands-free over the 91-day inclusive window from `2026-12-12` to `2027-03-12` against official zero-key ISO public feeds.

| Book | Market & feed | Strategy & constraints | Pre-gate deadline (Day D-1) | Live tearsheet |
| :--- | :--- | :--- | :--- | :--- |
| **Book 1: CAISO 4h BESS** (`caiso/`) | Official CAISO OASIS 15-min FMM (`PRC_RTPD_LMP` v3) on `TH_SP15_GEN-APND` and `TH_NP15_GEN-APND` | Pure-physics Zero-ML Hourly Cycle-Cap Analytical SDP. `100 MW / 400 MWh` LFP, `86%` RTE, `5%` to `95%` SoC, `$15/MWh` discharge wear, `1.5 cyc/day` cap, strict `T-75m` lock-time SoC. | `22:45:00 America/Los_Angeles` | [caiso/tearsheet.md](caiso/tearsheet.md) · [daily_pnl.csv](caiso/daily_pnl.csv) |
| **Book 2: NYISO Virtuals** (`nyiso/`) | Official NYISO MIS public CSVs across all 11 directly biddable Load Zones | Empirical shift-factor model (`R^2 = 0.9847`, 60-day half-life) across 8 hedged corridors, `40 MW/zone` net cap. Sits in cash during calm low-congestion weather. | `05:00:00 America/New_York` | [nyiso/tearsheet.md](nyiso/tearsheet.md) · [daily_pnl.csv](nyiso/daily_pnl.csv) |

## Verify everything locally

Anyone on Linux, macOS, or Windows can audit the entire ledger using standard Python 3 and OpenSSL 3. There are no pip installs, no API keys, and zero trust in `.pem` files stored inside the repository (`verify.py` embeds the four public TSA root pins directly in code).

```bash
git clone https://github.com/SaiStyles/Sophos-Live-Ledger.git
cd Sophos-Live-Ledger
python3 verify.py          # verifies both active live ledgers (nyiso/ and caiso/)
python3 verify.py caiso    # verifies CAISO 4h BESS ledger only
python3 verify.py nyiso    # verifies NYISO Virtuals ledger only
```

Checks enforced on every run:

- Genesis `prereg.json` (`H0`) integrity and unbroken daily `prev_hash` chain with zero missing calendar days.
- CMS-only RFC 3161 TSA verification against hardcoded public roots with `-attime` evaluation and strict pre-gate timestamp margins.
- Time-bounded `code_git_sha` pinning across `prereg.json` and `H0`-bound operational addenda.
- Salted reveal hash matching (`bids.csv` + `salt.txt`), cross-day `hour_utc` rejection, and `daily_pnl.csv` accounting consistency.

## Genesis hashes and pinned code audit trail

Every operational hardening update applied during the live window carries 4x RFC 3161 timestamps and zero changes to model alpha logic.

<details open>
<summary><strong>Book 1 (caiso/)</strong>: Genesis H0, pinned commits, and operational addenda</summary>

| Artifact | Value / Scope |
| :--- | :--- |
| Genesis `H0` (`caiso/prereg.json` SHA-256) | `81e750d9c94f789f27222205aaf65cb7dda9568970cf83d77e2174741e54a7ec` |
| Day-0 pinned commit (`caiso-live-v1`) | `cf55aecdbdcf6a94a3389ceee9d31555f014a929` |
| [Addendum 001](caiso/addenda/001-ops-and-verifier-hardening.md) (`caiso-live-v2`, 4x TSA pre-Day-3) | Pins `df9844c698a68c4f15f394503919ccec608d25a8`. Adds OASIS XML-in-CSV retry, cross-day policy overwrite rejection, MTM-adjusted capture %, window-end clamp, and hardcoded TSA root pinning. Zero model change. |
| [Addendum 002](caiso/addenda/002-final-audit-polish.md) (`caiso-live-v3`, 4x TSA pre-Day-3) | Pins `f43098aaead77d7a9cd3f49c6e8d65035804065e`. Adds CMS-only RFC 3161 verification, asymmetric inventory MTM (`<= 100%` Oracle invariant), strict OASIS `<ERR_CODE>1001` and `BadZipFile` retries, fallback HTTP budget, `-$150/MWh` floor clearing, and safe settle git pathspecs. Zero model change. |

</details>

<details open>
<summary><strong>Book 2 (nyiso/)</strong>: Genesis H0, pinned commits, and operational addenda</summary>

| Artifact | Value / Scope |
| :--- | :--- |
| Genesis `H0` (`nyiso/prereg.json` SHA-256) | `29c06ae84941664104330120a0ae71f8198b34516146f4a9faf67dabd1aa91d1` |
| Day-0 pinned commit | `c5c95d5afa0b096bf51a5fbd1b97b61e581b148f` |
| [Addendum 001](nyiso/addenda/001-preflight-code-pin.md) (4x TSA pre-Day-1) | Pins `278e8cc4713f3f4300dd92448036712aa4ceee76`. DST fixes and `max_bid_spread` schema clarification. |
| [Addendum 002](nyiso/addenda/002-ops-and-verifier-hardening.md) (4x TSA pre-Day-3) | Pins `87e011c7924fb3f315399c9db943ae73986398c0`. Adds pre-gate `NO_TRADE` fallback, reveals-before-settle ordering, atomic completeness-checked caches, and hardcoded TSA root pinning. Zero model change. |
| [Addendum 003](nyiso/addenda/003-final-audit-polish.md) (4x TSA pre-Day-3) | Pins `f6eddbd06cef9387b5ef1b088978339ca3dd547a`. Adds CMS-only RFC 3161 verification, `H0`-bound addendum and strict `daily_pnl.csv` checks, NYISO settlement leaf-hash/window verification, fallback HTTP budget, and safe settle git pathspecs. Zero model change. |

</details>

<details>
<summary>Repository layout</summary>

```text
Sophos-Live-Ledger/
├── .github/workflows/verify.yml   # Automated twice-daily OpenSSL 3 audit
├── verify.py                      # Standalone zero-dependency verifier (4 hardcoded TSA roots)
├── caiso/
│   ├── prereg.json                # Genesis parameters & H0 anchor
│   ├── addenda/                   # TSA-stamped operational addenda (001, 002)
│   ├── commits/YYYY-MM-DD/        # Pre-gate commit.json + 4x .tsr + commit.ots
│   ├── reveals/YYYY-MM-DD/        # Post-settlement bids.csv + salt.txt
│   ├── daily_pnl.csv              # Immutable per-day settlement & OASIS FMM SHA-256
│   └── tearsheet.md               # Continuous multi-day MILP Oracle summary
├── nyiso/                         # Identical structure for NYISO Virtual Spreads
└── prereg.json                    # Legacy pre-Day-1 aborted PJM pre-registration (0 trades)
```

</details>

> [!NOTE]
> The root `prereg.json` (`2026-12-11` PJM pre-registration) is kept append-only for transparency. It was aborted before Day 1 (`0` commitments, `0` trades) after GridStatus.io's free-tier monthly row cap blocked automated daily pulls, pending remapping onto PJM's 47 UTC-eligible `*_RESID_AGG` and hub pnodes. You can still inspect it with `python3 verify.py pjm`.
