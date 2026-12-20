# CVE Compass

[![CI](https://github.com/joshuaweiiii/CVE_Compass/actions/workflows/ci.yml/badge.svg)](https://github.com/joshuaweiiii/CVE_Compass/actions/workflows/ci.yml)

**Match real NVD vulnerabilities to a company's machines and rank what to patch first.**

Don't have much time? Read here instead: [CVE Compass in 2 Minutes](docs/summary.md)

## Table of Contents

- [Overview](#overview)
- [Results](#results)
- [Dashboard](#dashboard)
- [Pipeline](#pipeline)
- [Data Model](#data-model)
- [Data Sources](#data-sources)
- [Key Findings and Limitations](#key-findings-and-limitations)
- [How to Run](#how-to-run)
- [Project Structure](#project-structure)
- [Roadmap](#roadmap)

## Overview

CVE Compass is a data engineering project that identifies which publicly reported software vulnerabilities (CVEs) affect an organization's computers, servers, and applications, then prioritizes which ones to fix first.

Security teams receive thousands of new CVEs every week. Most don't affect their machines, and of the ones that do, only a few are truly urgent. CVE Compass pulls real vulnerability data from the National Vulnerability Database (NVD), matches it against a company's software inventory, joins asset and patch information, and ranks each exposure so the team can focus on what matters.

Company data (assets, installed software, patch tickets) is synthetic, so the project is safe, legal, and fully shareable. Vulnerability data is real.

The pipeline runs locally in plain Python and in PySpark, and again on Databricks as Bronze / Silver / Gold Delta tables. All three produce the same results. Raw and final data are also stored in Azure Data Lake Storage, with an Azure Data Factory pipeline copying files between layers. Results are presented in a two-page Power BI dashboard (see [Dashboard](#dashboard)).

## Results

One week of real CVEs (published Sept 1–7, 2026) matched against a synthetic 500-machine company:

| Metric | Value |
|---|---|
| CVEs pulled from NVD | 2,204 |
| CVEs matchable (have CPE product data) | 580 (26%) |
| Synthetic assets / installed software rows | 500 / 1,396 |
| Exposures found (asset + CVE + product) | 18,056 |
| Assets with at least one exposure | 470 of 500 |
| Patch tickets (synthetic) | 9,773 |

Priority breakdown:

| Priority | Exposures | Meaning |
|---|---|---|
| `patch_now` | 37 | Open, CRITICAL severity, internet-exposed, high-criticality asset |
| `review` | 13,642 | Still needs attention, but not urgent |
| `done` | 4,377 | Already patched |

Out of 18,056 exposures, the security team gets a short list of **37** to fix immediately.

The PySpark rebuild (`spark_match.py`) reproduces these results exactly: a row-by-row comparison against the Python output found zero differences across all 18,056 exposures. The Databricks Gold table (`gold_exposures`) matches the same totals: 18,056 exposures, 470 assets, 37 `patch_now`.

## Dashboard

Power BI report built in the browser (Power BI Service) from `exposures.csv`. Slicers for device type, severity, and internet exposure are synced across both pages.

**Overview:** headline numbers, the 37 `patch_now` exposures sorted by CVSS score, and exposures by priority.

![Power BI Overview page](docs/images/powerbi_overview.png)

**Breakdown:** patch status, most-affected products, and severity by device type.

![Power BI Breakdown page](docs/images/powerbi_breakdown.png)

What the dashboard shows:

- **Severity alone isn't priority.** Laptops and workstations carry ~4,200 CRITICAL exposures, but none are `patch_now` because they aren't internet-exposed, high-criticality machines. Every `patch_now` item is a server or VM.
- **Four CVEs make up the whole urgent list.** n8n `CVE-2026-85165` (CVSS 9.9) accounts for 17 of the 37 `patch_now` rows, then undici `CVE-2026-84961` (10), curl `CVE-2026-18924` (6), and curl `CVE-2026-19931` (4).
- **Browsers and email drive volume.** Chrome, Thunderbird, and Firefox account for ~13,400 of 18,056 exposures because they're installed on every laptop and workstation.
- **Over half of exposures are still open** (9,883), with 4,377 patched.

## Pipeline

```text
fetch_nvd_window.py ──► profile_nvd_window.py
        │
        ▼
generate_synthetic.py ──► match_window.py ──► generate_synthetic_patches.py ──► match_window.py
(assets + software)        (exposures)          (patch tickets)                  (final exposures
                                                                                   with patch status)
                                                                          or ──► spark_match.py
                                                                                  (same result in
                                                                                   PySpark, Parquet)
```

| Script | What it does | Output |
|---|---|---|
| `scripts/fetch_nvd_window.py` | Pulls every CVE published in a date window from the NVD API 2.0, paginating 2,000 at a time | `data/raw/nvd/window_page_*.json` |
| `scripts/profile_nvd_window.py` | Profiles the pull: coverage counts and top affected products | printed summary |
| `scripts/generate_synthetic.py` | Generates 500 assets and their installed software (seeded, reproducible) | `data/raw/synthetic/generated/assets500.json`, `installed_software1396.json` |
| `scripts/match_window.py` | Matches CVE products and version ranges to installed software, joins assets and patches (all `open` if no patch file yet), assigns priority | `data/processed/exposures_window.json` |
| `scripts/generate_synthetic_patches.py` | Generates patch tickets for ~60% of asset + CVE pairs, weighted by priority | `data/raw/synthetic/generated/patches_records9773.json` |
| `scripts/spark_match.py` | PySpark version of `match_window.py`: flattens nested NVD JSON with `explode`, joins on vendor + product, checks version ranges, joins assets and patches, assigns priority | `data/processed/exposures_spark/` (Parquet) |
| `scripts/check_quality.py` | Data quality rules for synthetic data and exposures (unique IDs, valid values, foreign keys, priority logic); exits 1 if any fail | printed PASS/FAIL report |
| `scripts/export_exposures_csv.py` | Converts the final exposures JSON to CSV for Power BI | `data/processed/exposures.csv` |
| `notebooks/01_bronze.py` | Databricks Bronze: load Volume JSON into Delta tables as-is | `workspace.cve_compass.bronze_*` |
| `notebooks/02_silver.py` | Databricks Silver: flatten NVD, clean company tables, CVSS scores | `workspace.cve_compass.silver_*` |
| `notebooks/03_gold.py` | Databricks Gold: match, prioritize, same 18,056 exposures as local | `workspace.cve_compass.gold_exposures` |

## Data Model

```text
┌─────────────┐         cve_id          ┌─────────────────┐
│     NVD     │─────────────────────────│  Patch records  │
│  (CVEs)     │                         │ asset_id+cve_id │
└──────┬──────┘                         └────────┬────────┘
       │                                         │
       │ match on vendor / product               │ asset_id
       │ + version range                         │
       │                                         ▼
┌──────▼──────────────┐                 ┌─────────────────┐
│ Installed software  │──── asset_id ───│     Assets      │
│ asset_id + vendor/  │                 │  (machines)     │
│ product / version   │                 └─────────────────┘
└─────────────────────┘
```

- **NVD → Installed software:** a CVE's `vulnerable: true` CPE entries are matched on vendor + product, then the installed version is checked against the exact version or `versionStart*` / `versionEnd*` range.
- **Installed software → Assets:** `asset_id` adds hostname, device type, business criticality, and internet exposure.
- **Exposure → Patch records:** `(asset_id, cve_id)` adds patch status. No ticket means `open`.

## Data Sources

**NVD CVE API 2.0 (real).** `https://services.nvd.nist.gov/rest/json/cves/2.0`. A free API key raises the rate limit from 5 to 50 requests per 30 seconds. The key is read from the `NVD_API_KEY` environment variable and never committed.

**Synthetic company data (generated).** Seeded with `random.seed`, so every run produces identical files.

- **Assets (500):** device type, OS, department, owner team, business criticality, internet exposure. 
  - Realism rules: servers are more often high criticality and internet-exposed; servers and VMs belong only to engineering or IT.
- **Installed software (1,396 rows):** 2–4 apps per server/VM, 2–3 per laptop/workstation, chosen from real products in the week's CVE data (Chrome, Firefox, Thunderbird, Kibana, Jenkins, n8n, curl, undici). 
  - Realism rules: Each product has vulnerable and patched versions.
- **Patch tickets (9,773):** ~60% of asset + CVE pairs get a ticket (assumption). 
  - Realism rules: Status weights depend on priority; `patch_now` exposures are never `accepted_risk`.

## Key Findings and Limitations

- **Only 26% of new CVEs are matchable.** NVD adds CPE product data only after analyst review; over half the week was `Deferred` (NVD does not plan to analyze it). Unmatched CVEs can't be tied to software by CPE.
- **Most severity scores come from vendors, not NVD.** The matcher uses NVD's Primary CVSS v3.1 score when available and falls back to the vendor/CNA Secondary score, recorded in `score_source`.
- **Products are counted once per CVE.** Some CVEs list every affected version separately (e.g., Cisco IOS XR: 333 entries from only 3 CVEs).
- **Platform conditions are ignored.** A Chrome CVE that only affects Chrome on Windows also matches Chrome on macOS. Handling CPE AND/OR logic is a future improvement.
- **Numeric versions only.** Versions with letters (e.g., OpenSSL `1.0.2k`) are not supported yet.
- **Synthetic percentages are assumptions**, not real-world statistics.

## How to Run

```bash
# 1. Set up
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Add your NVD API key (https://nvd.nist.gov/developers/request-an-api-key)
export NVD_API_KEY="your-key-here"

# 3. Pull and profile one week of CVEs
python scripts/fetch_nvd_window.py
python scripts/profile_nvd_window.py

# 4. Generate synthetic assets and software
python scripts/generate_synthetic.py

# 5. First match (if no patch file exists yet, every exposure is treated as open)
python scripts/match_window.py

# 6. Generate patch tickets from those exposures
python scripts/generate_synthetic_patches.py

# 7. Final match, now joined with patch status
python scripts/match_window.py

# 8. (Optional) Same match in PySpark, saved as Parquet
python scripts/spark_match.py

# 9. Data quality checks (exposure checks run only if step 7's output exists)
python scripts/check_quality.py
```

The generated patch tickets are already committed, so steps 5–6 are optional. Running step 7 alone uses the committed tickets.

Step 8 needs Java 17 or 21 installed, since Spark runs on the JVM. Check with `java -version`.

### Databricks (Free Edition)

1. Upload the five raw JSON files to a Volume (e.g. `/Volumes/workspace/cve_compass/raw/`).
2. Import `notebooks/01_bronze.py`, `02_silver.py`, and `03_gold.py` into the Workspace.
3. Run them in order. Gold should print 18,056 exposures and 37 `patch_now`.

### Azure

All resources live in one resource group (`rg-cve-compass`, West US 2) with a $20 actual-spend budget alert.

| Resource | Name | Purpose |
|---|---|---|
| ADLS Gen2 storage account (hierarchical namespace on) | `stdcvecompassjgwei` | Cloud data lake |
| Container `raw` | `raw/nvd/`, `raw/synthetic/` | Raw NVD pulls and synthetic company data |
| Container `gold` | `gold/exposures_window.json` | Final 18,056 exposures, read by Power BI |
| Data Factory | `adf-cve-compass-jgwei` | Orchestration |
| Linked service | `ls_adls_cve_compass` | Data Factory's connection to the storage account |
| Pipeline | `pl_copy_raw_to_bronze_demo` | Copy activity: `raw/synthetic/.../assets500.json` → `raw/bronze_demo/` (datasets `ds_assets_source` and `ds_assets_sink`) |

Azure SQL was planned as the serving layer but could not be created: the Azure for Students subscription only allows certain regions, the university adds a US-only policy, and the allowed US regions had no SQL capacity. ADLS `gold` serves the final data instead.

## Project Structure

```text
cve_compass/
├── scripts/                     # local Python + PySpark pipeline
├── notebooks/                   # Databricks Bronze / Silver / Gold
├── data/
│   ├── raw/nvd/                 # NVD pulls (not committed; re-create with fetch script)
│   ├── raw/synthetic/generated/ # generated assets, software, patch tickets
│   └── processed/               # exposures output: JSON (Python) and Parquet (Spark), not committed
├── prototype/                   # early versions: first API call, substring matcher, hand-written samples
├── docs/summary.md              # 2-minute project summary
├── docs/dev_notes.md            # development notes and learning log
├── docs/images/                 # Power BI dashboard screenshots
└── requirements.txt             # Python dependencies
```

## Roadmap

- [x] Local Python pipeline: NVD pull, profiling, synthetic data, version-range matching, prioritization
- [x] PySpark: rebuild flattening and joins as DataFrames (matches Python output exactly)
- [x] Databricks: Bronze / Silver / Gold Delta tables (same 18,056 exposures)
- [x] Azure: ADLS Gen2 storage (raw + gold), Data Factory copy pipeline (Azure SQL blocked by subscription region policy; ADLS `gold` serves instead)
- [x] Power BI: exposure and priority dashboard (Overview + Breakdown pages)
- [ ] CISA KEV: flag actively exploited CVEs and factor them into priority
- [x] Data quality checks (`check_quality.py`) and CI (GitHub Actions runs them on every push)

---

Development notes and learning log: [`docs/dev_notes.md`](docs/dev_notes.md)
