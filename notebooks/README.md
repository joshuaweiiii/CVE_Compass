# Databricks notebooks

Run these in order on **Databricks Free Edition** after uploading the raw JSON files to a Volume.

| Notebook | Layer | Writes |
|---|---|---|
| `01_bronze.py` | Bronze | `bronze_*` Delta tables from Volume JSON |
| `02_silver.py` | Silver | flat company tables + `silver_cve_products` + `silver_cve_scores` |
| `03_gold.py` | Gold | `gold_exposures` (18,056 rows, 37 `patch_now`) |

Default paths assume:

- Volume: `/Volumes/workspace/cve_compass/raw/`
- Schema: `workspace.cve_compass`

Import into Databricks: Workspace → Import → choose the `.py` file (Databricks source format with `# COMMAND ----------` cell markers).
