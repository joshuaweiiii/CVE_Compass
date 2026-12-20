# CVE Compass — Development Notes

Learning log and design notes behind the project. For the project summary, results, and how to run it, see the [README](../README.md).

## Contents

- [1. NVD API Basics](#1-nvd-api-basics)
- [2. Useful NVD JSON Paths](#2-useful-nvd-json-paths)
- [3. Prototype: Hand-Written Synthetic Data](#3-prototype-hand-written-synthetic-data)
- [4. Prototype: First Matcher](#4-prototype-first-matcher)
- [5. NVD Week Profiling (Sept 1–7, 2026)](#5-nvd-week-profiling-sept-17-2026)
- [6. Generated Synthetic Data](#6-generated-synthetic-data)
- [7. Version-Range Matcher](#7-version-range-matcher)
- [8. Generated Patch Tickets](#8-generated-patch-tickets)
- [9. PySpark Rebuild](#9-pyspark-rebuild)
- [10. Databricks Bronze / Silver / Gold](#10-databricks-bronze--silver--gold)
- [11. Azure (ADLS + Data Factory)](#11-azure-adls--data-factory)
- [12. Power BI Dashboard](#12-power-bi-dashboard)
- [13. Data Quality Checks and CI](#13-data-quality-checks-and-ci)
- [14. Open Issues / Future Improvements](#14-open-issues--future-improvements)

---

## 1. NVD API Basics

- Endpoint: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- API key goes in the request **header** named exactly `apiKey` (not `api_key` — NVD silently ignores the wrong name and treats the request as anonymous).
- Key is stored in `~/.zshrc` as `export NVD_API_KEY="..."` and read with `os.environ.get("NVD_API_KEY")`. Never put it in code.
- Rate limits: 5 requests / 30 sec without a key, 50 with a key.
- Pagination: `resultsPerPage` (max 2,000) + `startIndex`. Loop until `startIndex >= totalResults`, adding `len(vulnerabilities)` each page.
- Date windows: `pubStartDate` and `pubEndDate` are required together, max 120 days apart, format `YYYY-MM-DDTHH:MM:SS.mmm`.
- Response `resultsPerPage` is how many came back, not how many were requested (page 2 of the week showed 204).

## 2. Useful NVD JSON Paths

| Field | Path |
|---|---|
| CVE ID | `vulnerabilities[i].cve.id` |
| Status | `vulnerabilities[i].cve.vulnStatus` (Analyzed, Modified, Deferred, Awaiting Analysis, Received, Rejected, ...) |
| Description | `vulnerabilities[i].cve.descriptions[0].value` |
| CVSS v3.1 score | `vulnerabilities[i].cve.metrics.cvssMetricV31[*].cvssData.baseScore` |
| CVSS v3.1 severity | `vulnerabilities[i].cve.metrics.cvssMetricV31[*].cvssData.baseSeverity` |
| Score type | `cvssMetricV31[*].type` — `Primary` (NVD) or `Secondary` (vendor / CNA) |
| Affected product (CPE) | `vulnerabilities[i].cve.configurations[*].nodes[*].cpeMatch[*].criteria` |
| Is it the vulnerable product? | `cpeMatch[*].vulnerable` (`true` = has the bug, `false` = platform it runs on) |
| Version range | `cpeMatch[*].versionStartIncluding` / `versionStartExcluding` / `versionEndIncluding` / `versionEndExcluding` |

CPE format: `cpe:2.3:part:vendor:product:version:...` — split on `:` → index 3 = vendor, 4 = product, 5 = version. Part is `a` (application), `o` (operating system), or `h` (hardware). When version is `*`, the real limits are in the range fields.

Notes:

- `cvssMetricV2` is mostly 1990s-era CVEs. Newer ones use V3.1 (and some V4).
- `configurations` only exists after NVD analysis — always check `"configurations" in cve` before reading it.

## 3. Prototype: Hand-Written Synthetic Data

First small versions of the company data, used to prove the joins work. Files now live in `prototype/data/`.

### Installed Software

Created synthetic softwares that have (`vendor` / `product` / `product version`), which matches to NVD criteria (`Affected Product`)

```json
[
  {
    "asset_id": "ASSET-001",
    "software_vendor": "openssl",
    "software_name": "openssl",
    "installed_version": "1.0.2",
    "last_observed_timestamp": "2026-08-01T12:00:00Z"
  },
  {
    "asset_id": "ASSET-001",
    "software_vendor": "apache",
    "software_name": "http_server",
    "installed_version": "2.4.49",
    "last_observed_timestamp": "2026-08-01T12:00:00Z"
  }
]
```

- `asset_id` — which machine has this software
- `software_vendor` — maps to CPE vendor
- `software_name` — maps to CPE product
- `installed_version` — maps to CPE version
- `last_observed_timestamp` — most recent software inventory scan

### Asset Inventory

Created synthetic assets (machines), one row per machine. `asset_id` matches synthetic installed softwares (one asset -> many softwares)

```json
{
  "asset_id": "ASSET-001",
  "hostname": "web-prod-01",
  "device_type": "server",
  "operating_system": "ubuntu",
  "department": "engineering",
  "business_criticality": "high",
  "internet_exposed": true,
  "asset_owner": "platform-team",
  "last_scan_timestamp": "2026-08-01T12:00:00Z"
}
```

- `asset_id` — unique machine ID
- `hostname` — human readable name
- `device_type` — server / laptop / workstation / etc.
- `operating_system` — what OS machine is using
- `department` — department who owns asset
- `business_criticality` — how important asset is for business (high / medium / low)
- `internet_exposed` — true if machine can be reached from internet
- `asset_owner` — team responsible for asset
- `last_scan_timestamp` — most recent full asset scan

### Patch Management

Created synthetic patch tracker. Tracks if specific CVE on specific asset has been fixed. Join keys: `asset_id` and `cve_id`.

```json
{
  "asset_id": "ASSET-001",
  "cve_id": "CVE-2021-41773",
  "first_detected_timestamp": "2026-08-01T12:00:00Z",
  "patch_available": true,
  "patch_status": "open",
  "patched_timestamp": null,
  "remediation_owner": "platform-team",
  "exception_reason": null
}
```

- `asset_id` — which machine with problem
- `cve_id` — unique vulnerability ID
- `first_detected_timestamp` — time when asset was flagged for corresponding CVE
- `patch_available` — true if fix possible/created
- `patch_status` — `open` / `in_progress` / `patched` / `accepted_risk`
- `patched_timestamp` — when it was fixed (`null` if not fixed)
- `remediation_owner` — who is assigned to fix it
- `exception_reason` — why `patch_status` = `accepted_risk` (otherwise `null`)

## 4. Prototype: First Matcher

`prototype/scripts/match_cve.py` matched one Apache CVE (CVE-2021-41773) plus 10 sample CVEs against the hand-written data.

- Matching was a **substring check**: vendor, product, and version all `in` the CPE criteria string.
- Joined assets by `asset_id` and patches by `(asset_id, cve_id)`; missing patch row → `open`.
- Priority rule (still used today):
  - `done` if patched
  - `patch_now` if open **and** CRITICAL **and** internet-exposed **and** high business criticality
  - otherwise `review`
- Result: 2 exposures (ASSET-001 → `patch_now`, ASSET-002 → `review`). Proved the data model works end to end.

Why it was replaced: real CPEs usually have version `*` with ranges in separate fields, so the substring check misses them (and could false-positive, e.g. `2.4.49` inside `2.4.490`).

## 5. NVD Week Profiling (Sept 1–7, 2026)

Pulled every CVE published Sept 1–7, 2026 with `scripts/fetch_nvd_window.py` (2 pages: 2,000 + 204). Profiled with `scripts/profile_nvd_window.py`.

| Check | CVEs | % of week |
|---|---|---|
| Total CVEs | 2,204 | 100% |
| Have `configurations` (CPE strings) | 580 | 26% |
| Have `cvssMetricV31` | 1,797 | 82% |
| Have a Primary v3.1 score | 207 | 9% |

`vulnStatus` breakdown:

| Status | CVEs | Have configurations |
|---|---|---|
| Deferred | 1,136 | 0 |
| Analyzed | 537 | 537 |
| Awaiting Analysis | 268 | 0 |
| Received | 188 | 0 |
| Modified | 43 | 43 |
| Rejected | 22 | 0 |
| Undergoing Analysis | 10 | 0 |

Why so low: NVD has an analysis backlog. CPE `configurations` and most Primary scores are only added when an NVD analyst reviews a CVE (Analyzed / Modified). Over half the week is `Deferred`, meaning NVD does not plan to analyze it. Most v3.1 scores are Secondary, from the reporting org (vendor / CNA), not NVD.

Top products by CVE count (only `vulnerable: true` entries, each product counted once per CVE):

| Vendor | Product | CVEs |
|---|---|---|
| arubanetworks | fabric_composer | 52 |
| google | chrome | 38 |
| dell | secure_connect_gateway | 36 |
| hpe | arubaos-cx | 34 |
| mozilla | thunderbird | 31 |
| nvidia | nemo_megatron_bridge | 30 |
| mozilla | firefox | 26 |
| elastic | kibana | 23 |
| ibm | i | 22 |
| misp-project | misp | 20 |

Takeaways:

- Counting every `cpeMatch` entry instead of once per CVE inflates products that list each version separately (Cisco IOS XR: 333 entries from only 3 CVEs × 111 versions). Fix: collect `(vendor, product)` pairs in a **set per CVE**, then add the set to a `Counter`.
- One CVE can affect several products (e.g. Firefox + Thunderbird share code), so total product counts (849) exceed the number of CVEs (580).
- `vulnerable: false` entries are platforms (e.g., Windows for a Chrome bug), not affected products, so they should not count.
- Version is often `*` in the CPE with the real range in `versionEndExcluding` / similar fields. → solved in [section 7](#7-version-range-matcher).
- Synthetic installed software should use real products from this list so matches actually happen. → done in [section 6](#6-generated-synthetic-data).

## 6. Generated Synthetic Data

`scripts/generate_synthetic.py` → `data/raw/synthetic/generated/`

- `random.seed(7)` so every run produces identical files.
- **Assets (500):** device type, OS from `os_by_device`, department, owner from `owners_by_department`, hostname like `server-luffy-007`.
- Realism rules:
  - Internet exposure chance by device: server 40%, VM 25%, laptop / workstation 2%.
  - Criticality weights `[high, medium, low]` by device: server `[60, 30, 10]`, VM `[40, 40, 20]`, laptop `[10, 40, 50]`, workstation `[20, 40, 40]`.
  - Servers and VMs only belong to engineering or IT.
- Owners are team names (not people) because people leave but teams stay, and it keeps the data shareable.
- **Installed software (1,396 rows):** 2–4 server apps per server/VM, 2–3 desktop apps per laptop/workstation, picked with `random.sample` (no duplicates on one machine).
- Software catalog uses real products from profiling. Each product has vulnerable versions plus one patched version, checked against the week's CVE ranges:

| Product | Versions (last = patched) |
|---|---|
| google / chrome | 151.0.7922.100, 152.0.7977.50, 152.0.7977.82 |
| mozilla / firefox | 153.1.0, 154.0.1, 155.0.1 |
| mozilla / thunderbird | 140.14.0, 153.1.0, 155.0.1 |
| elastic / kibana | 8.19.20, 9.4.5, 9.6.0 |
| jenkins / jenkins | 2.568.1, 2.579, 2.580 |
| n8n / n8n | 2.35.3, 2.36.1, 2.37.0 |
| haxx / curl | 8.15.0, 8.21.0, 8.22.0 |
| nodejs / undici | 7.29.0, 8.10.1, 8.10.2 |

Lesson learned: a probability like `random.random() < 0.4` must be rolled **inside** the loop. Putting it in a dict before the loop rolls once, so every server got the same answer.

## 7. Version-Range Matcher

`scripts/match_window.py` replaced the prototype matcher.

- `version_tuple("8.22.0")` → `(8, 22, 0)` so versions compare as numbers. String compare is wrong: `"8.9.0" < "8.22.0"` is `False`.
- `is_version_vulnerable(installed, cpe_match)`:
  - exact version in the CPE → must equal the installed version
  - `*` → start vulnerable, then rule out with each range key that exists

| Key | Not vulnerable if installed is... |
|---|---|
| `versionStartIncluding` | `<` start |
| `versionStartExcluding` | `<=` start |
| `versionEndIncluding` | `>` end |
| `versionEndExcluding` | `>=` end |

- Skips `Rejected` CVEs and CVEs without `configurations`.
- Score: Primary v3.1 if present, else Secondary, recorded as `score_source`. Without the fallback, 14,383 exposures would have had no score.
- `software_by_product` groups software by `(vendor, product)` so each CPE only checks machines that have that product.
- `seen` set prevents duplicate rows when a CVE lists the same product in several `cpeMatch` entries.
- Result: 18,056 exposures across 470 of 500 assets.

## 8. Generated Patch Tickets

`scripts/generate_synthetic_patches.py` → `data/raw/synthetic/generated/patches_records9773.json`

- One ticket per `(asset_id, cve_id)`, not per exposure row. 18,056 exposures → 16,158 unique pairs. All 1,898 repeats were the same CVE hitting **Firefox and Thunderbird** on the same machine.
- ~60% of pairs get a ticket (assumption). No ticket → matcher treats it as `open` (found by the scanner, but nobody has created a ticket yet).
- Status weights `[patched, in_progress, open, accepted_risk]` by urgency. Urgency is computed from severity + internet exposure + criticality, not from the exposure's `priority` field, because `priority` already includes old patch tickets (a `done` row crashed the generator on a rerun).
  - `patch_now`: `[60, 30, 10, 0]` — critical, exposed, important machines are never accepted risk
  - `review`: `[40, 20, 25, 15]`
- `patched_timestamp` only on patched rows; `exception_reason` only on accepted-risk rows (pattern: set both to `None`, then overwrite inside `if`).
- `remediation_owner` comes from the asset's `asset_owner`.
- Result: 9,773 tickets. After joining into the matcher: `patch_now` dropped 76 → 37, and 4,377 exposures became `done`.
- `match_window.py` still runs if the patch file is missing (everything treated as `open`).

## 9. PySpark Rebuild

`scripts/spark_match.py` → `data/processed/exposures_spark/` (Parquet)

Same logic as `match_window.py`, rewritten as DataFrame operations. Verified with a row-by-row comparison (`exceptAll` in both directions) against `exposures_window.json`: 0 differences across all 18,056 exposures.

Setup: `pip install pyspark` (4.2.0) plus Java 17 or 21, because Spark runs on the JVM.

### Python → Spark

| Python (`match_window.py`) | Spark (`spark_match.py`) |
|---|---|
| `json.load` | `spark.read.option("multiLine", True).json(...)` |
| nested `for` loops over configurations / nodes / cpeMatch | one `explode` per level |
| `if not cpe_match["vulnerable"]: continue` | `.filter(col("cpe_match.vulnerable") == True)` |
| `criteria.split(":")[3]` | `split(col("cpe_match.criteria"), ":")[3]` |
| `software_by_product` dict lookup | `.join(...)` on vendor + product |
| `version_tuple` | `version_array`: `transform(split(...), lambda part: part.cast("int"))` |
| `seen` set | `.dropDuplicates(["asset_id", "cve_id", "vendor", "product"])` |
| `patches_by_id.get(...)` → `"open"` if missing | left join + `coalesce(col("patch_status"), lit("open"))` |
| `if / elif / else` priority | `when(...).when(...).otherwise(...)` |
| `json.dump` | `.write.mode("overwrite").parquet(...)` |

### Flattening the NVD JSON

Each step selects the columns to keep and explodes one list. `cve_id` and `vuln_status` must be listed in every `select`, or they are dropped.

| DataFrame | One row per... | Rows |
|---|---|---|
| `nvd_df` | page file (wildcard path) | 2 |
| `vulns_df` | CVE | 2,204 |
| `configs_df` | configuration (CVEs without one disappear, replacing the Python `continue`) | 787 |
| `nodes_df` | node | 1,071 |
| `cpe_matches_df` | cpeMatch entry | 7,739 |
| `vulnerable_df` | `vulnerable: true`, not Rejected | 2,053 |
| `cve_products_df` | flat: vendor, product, cpe_version, range fields | 2,053 (580 CVEs) |

- Configuration = one setup where the CVE applies (e.g., Chrome on Windows). Node = a group of products in that setup. cpeMatch = one product or platform.
- `select` on a nested field (`col("vuln.cve.id")`) pulls it up to a top-level column. The dot means "go inside," like `vuln["cve"]["id"]`.

### Matching

| Step | Rows |
|---|---|
| Join `cve_products_df` to software on vendor + product (versions not compared yet) | 54,888 candidates (500 assets, 131 CVEs) |
| Version check | 18,596 |
| `dropDuplicates` | 18,056 exposures (470 assets) |

- Join size = CVE range rows × machines with that product. Example: 20 Firefox ranges × 5 Firefox machines = 100 candidate rows.
- Version arrays compare left to right like Python tuples.
- A `NULL` range field means no limit on that side, so each check is `col(field).isNull() | (installed >= version_array(field))`.
- All 540 duplicates were a machine's version falling inside two different ranges of the same CVE.

### CVSS Score

Built as a separate `cve_scores_df` (one row per CVE) and joined on `cve_id`, instead of carrying score columns through every explode.

- `filter_array(cvssMetricV31, lambda m: m.type == "Primary")` keeps Primary entries.
- `try_element_at(..., lit(1))` takes the first one, or `NULL` if none. It counts from 1, and doesn't error on an empty list.
- `coalesce(primary, secondary)`: Primary first, else Secondary, same as `get_cvss_v31`.

### Gotchas

- **`_corrupt_record`:** Spark expects one JSON record per line by default. The generated files are one indented list, so they need `multiLine`.
- **`FIELD_NOT_FOUND` for `versionStartExcluding`:** Spark builds the schema from the data, and no CVE in this week uses that field, so the column doesn't exist.
- **Scary wildcard warning:** reading `window_page_*.json` prints a `FileNotFoundException` stack trace marked `WARN`. Spark first checks for a folder with that literal name, then expands the wildcard. Harmless.
- **`df.vulnerable` fails for nested fields.** Use `col("cpe_match.vulnerable")`.
- **Conditions use `&`, `|`, `~`**, not `and` / `or` / `not`, and each condition needs its own parentheses.
- **`printSchema` without `()`** prints `<bound method ...>` instead of the schema.
- **Each `.count()` reruns the plan** (lazy evaluation). Debug counts after every step were removed once the counts matched.
- **Spark is slower here:** ~7 seconds, mostly startup. It pays off on data too big for one machine, not 18,000 rows.
- **Parquet output is a folder:** one `part-00000-*.snappy.parquet` data file, an empty `_SUCCESS` marker (write finished), and hidden `.crc` checksums. 42 KB vs 7.8 MB for the same rows as JSON.

## 10. Databricks Bronze / Silver / Gold

Notebooks in `notebooks/`. Ran on Databricks Free Edition. Same logic as `spark_match.py`, split across three layers of Delta tables under `workspace.cve_compass`.

| Layer | Notebook | What it does | Key tables |
|---|---|---|---|
| Bronze | `01_bronze.py` | Read Volume JSON as-is into Delta | `bronze_assets`, `bronze_installed_software`, `bronze_patches`, `bronze_nvd_page_0/1` |
| Silver | `02_silver.py` | Flatten NVD; clean company tables; CVSS scores | `silver_cve_products` (2,053), `silver_cve_scores` (2,204), silver assets/software/patches |
| Gold | `03_gold.py` | Join, version check, priority | `gold_exposures` (18,056; 37 `patch_now`) |

- **Workspace** (sidebar) = notebooks. **Catalog** catalog named `workspace` = where tables and volumes live.
- Bronze NVD pages are still 1 row each (nested). Flattening is Silver.
- **Gotcha:** saving each NVD page as its own Bronze table freezes different nested schemas. Unioning them in Silver needs `unionByName(..., allowMissingColumns=True)` after exploding each page. Local `spark_match.py` never hit this because it read both JSON files in one wildcard load and merged schemas while reading.
- Verified: Gold totals match local Python/PySpark exactly.

## 11. Azure (ADLS + Data Factory)

Azure for Students subscription (~$100 credit). Everything sits in resource group `rg-cve-compass` (West US 2) with a $20 **actual-spend** budget alert.

| Piece | What it is |
|---|---|
| Resource group | Project folder for every Azure resource; deleting it deletes everything inside |
| Resource Manager | Azure's control system that creates/updates/deletes resources (and enforces policies) |
| ADLS Gen2 (`stdcvecompassjgwei`) | A storage account with **hierarchical namespace** turned on (real folders). Containers: `raw` (NVD + synthetic) and `gold` (`exposures_window.json`) |
| Data Factory (`adf-cve-compass-jgwei`) | Orchestration: moves data and schedules work |
| Linked service (`ls_adls_cve_compass`) | Saved connection from Data Factory to the storage account |
| Dataset (`ds_assets_source`, `ds_assets_sink`) | Pointer to a file/folder through a linked service |
| Pipeline (`pl_copy_raw_to_bronze_demo`) | One Copy activity: source dataset → sink dataset (`raw/bronze_demo/assets500.json`) |

- **Debug vs Trigger:** Debug runs the pipeline now from the editor (shows under Monitor → **Debug** tab, not Triggered). Trigger runs it on a schedule or on demand from the published version.
- **Publish** = save pipeline/dataset/linked service changes to the factory. Running doesn't need a publish; `Publish all` is greyed out when nothing changed.
- **Verify copies in the Portal** (storage account → Containers), not in Data Factory Studio.

### Gotchas

- **Region policies:** Azure for Students allows only a few regions (`canadacentral`, `westus2`, `swedencentral`, `belgiumcentral`, `northcentralus`), and UC Davis adds a US-only policy (`RequestDisallowedByPolicy`). West US and Central US were rejected outright.
- **Azure SQL blocked:** the allowed US regions (`westus2`, `northcentralus`) returned SQL capacity errors. Decision: skip Azure SQL and serve the final data from the ADLS `gold` container.
- **Storage region:** West US not offered, so West US 2. An extra storage account created by mistake in North Central US was deleted.
- **Default dataset names** (`Binary2`, `Binary3`) were renamed to `ds_assets_source` / `ds_assets_sink` so the pipeline reads clearly.

## 12. Power BI Dashboard

Built in the browser (Power BI Service at `app.powerbi.com`, UC Davis account). Power BI Desktop is Windows-only, so it wasn't an option on a Mac.

**Data path:** `exposures_window.json` → `scripts/export_exposures_csv.py` → `exposures.csv` → **Create → CSV** upload → semantic model `cve_compass_exposures` → report. The browser version handles CSV much more easily than nested JSON.

| Page | Visuals |
|---|---|
| Overview | Cards (Total Exposures, Assets Affected, Patch Now), Patch Now table sorted by `base_score`, Exposures by priority bar chart |
| Breakdown | Exposures by patch status, Top affected products, Severity by device type (stacked) |

Slicers for `device_type`, `base_severity`, `internet_exposed` sit on both pages.

### Measures

| Card / visual | Field | Aggregation | Expected |
|---|---|---|---|
| Total Exposures | `cve_id` | Count | 18,056 |
| Assets Affected | `asset_id` | **Count (Distinct)** | 470 |
| Patch Now | `cve_id` + visual filter `priority = patch_now` | Count | 37 |

- **Count vs Count (Distinct):** Count counts rows; Count (Distinct) counts unique values. One machine appears in many exposure rows, so assets need Distinct. `cve_id` with Distinct would give 131 (matched CVEs), not exposures.
- **Filters pane controls which rows are counted; the field dropdown in the Visualizations pane controls how they're counted.**
- `base_score` defaulted to **Sum** in the table; set to **Don't summarize** to show each row's score.
- All numbers matched Python / PySpark / Databricks exactly.

### Layout

- Canvas is **1920 × 1080**. Positions are set exactly in Format visual → General → Properties (X, Y, width, height).
- 20 px margins and gaps: three cards at width 613 (X = 20, 653, 1287); bottom row two visuals at width 930 (X = 20, 970).
- Height is capped at `1080 − Y`, so a visual can't extend past the bottom of the page.
- Default fonts look tiny on a 1920-wide canvas; card values ~36, slicer text ~14, title ~32.
- Severity colors set by meaning (CRITICAL red, HIGH orange, MEDIUM yellow, LOW gray).

### Gotchas

- **No Upload button in My workspace:** use **Create → CSV** in the left sidebar instead.
- **Display units:** cards showed `18.056K`; fixed under Callout → Values → Display units → None (the search box in the Format pane finds it fastest). The similar setting under Trend chart is unrelated.
- **Font size vs width:** table values at 12 added a horizontal scrollbar, so 11.5 was kept.
- **Slicers synced automatically** when copied from Overview and pasted onto Breakdown.
- **Dropdown slicers overlap visuals when open.** That's normal; only the closed box needs to stay clear.

### Takeaways

- Laptops and workstations have ~4,200 CRITICAL exposures, but every `patch_now` row is a server (26) or VM (11). Severity alone isn't priority.
- Four CVEs make up all 37 `patch_now` rows: n8n `CVE-2026-85165` (17), undici `CVE-2026-84961` (10), curl `CVE-2026-18924` (6), curl `CVE-2026-19931` (4).
- Chrome, Thunderbird, Firefox account for ~13,400 of 18,056 exposures.

## 13. Data Quality Checks and CI

### `scripts/check_quality.py`

A list of rules the data must follow. Each rule prints `PASS` or `FAIL`; every rule runs even if an earlier one fails, so one run shows all problems. Exits with code 1 if anything failed (that's what makes CI go red).

| Group | Rules |
|---|---|
| Assets | 500 rows; unique `asset_id` and hostname; valid `device_type` / `business_criticality`; `internet_exposed` is a real boolean |
| Installed software | 1,396 rows; every `asset_id` exists in assets (foreign key); no empty vendor/product/version; versions are numeric dotted; one version per product per asset |
| Patch tickets | 9,773 rows; every `asset_id` exists in assets; valid `patch_status`; one ticket per asset + CVE; `patched_timestamp` set only when `patched`; `exception_reason` set only when `accepted_risk` |
| Exposures | 18,056 rows; no empty IDs; no duplicate asset + CVE + product; valid priority / status; `base_score` 0–10; `done` if and only if `patched`; every `patch_now` row meets all four rule conditions |

- **Exposures checks are skipped if `exposures_window.json` doesn't exist.** It isn't committed, so CI only checks the synthetic data. Run the script locally after `match_window.py` to check everything.
- First run: 26/26 passed.
- Types of checks used: **row counts**, **uniqueness**, **allowed values**, **foreign keys** (child rows point to a real parent), **consistency between fields** (status vs timestamp), and **business rules** (priority logic).

### GitHub Actions (`.github/workflows/ci.yml`)

On every push to `main` (and every pull request), GitHub starts a temporary Ubuntu machine, checks out the repo, installs Python 3.12, and runs `python scripts/check_quality.py`. Result shows as a ✓ / ✗ next to the commit and in the **Actions** tab.

- **Doesn't install `requirements.txt`:** the checks only use the standard library, and installing `pyspark` would add a large download to every run for nothing.
- **README badge:** `actions/workflows/ci.yml/badge.svg` shows passing / failing.
- **Gotcha:** right after the first run the badge showed "no status" even though the commit had a green ✓. GitHub caches badge images; a hard refresh (Cmd + Shift + R) or a few minutes fixes it.
- Tested before pushing by running the script in a fresh `git clone` (no local exposures file), which is what CI sees.

## 14. Open Issues / Future Improvements

- **Platform conditions ignored:** CPE AND/OR logic is not evaluated, so a "Chrome on Windows" CVE also matches Chrome on macOS.
- **Letter versions:** `version_tuple` only handles numbers (`1.0.2k` would crash).
- **Coverage:** only 26% of new CVEs have CPE data. Other sources (vendor advisories, description parsing) could fill gaps.
- **Accepted risk priority:** currently shows as `review`; could get its own label so it doesn't clutter the to-do list.
- **Timestamps:** synthetic timestamps are fixed strings; could be randomized within realistic ranges.
- **`versionStartExcluding` in Spark:** `spark_match.py` / Gold don't check it, because the field doesn't exist in this week's data. A future pull that includes it would be read but ignored. Fix: define the schema explicitly, or add the column when it's missing.
- **ADF only copies one demo file:** the pipeline could be extended to copy all raw files, run on a schedule trigger, and call the Databricks notebooks.
- **Power BI uses a manual CSV upload:** refreshing needs a re-export and re-upload. Connecting Power BI directly to ADLS `gold` would automate it.
- **CISA KEV:** flag actively exploited CVEs and add them to the `patch_now` rule.
- **Unit tests:** add `pytest` tests for `version_tuple`, `is_version_vulnerable`, and the priority rule using tiny hand-made inputs, and run them in CI.
- **CI can't check exposures:** the NVD pulls and exposures output aren't committed. A small committed sample (a few CVEs + expected exposures) would let CI test the matcher end to end.
