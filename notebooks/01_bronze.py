# Databricks notebook source
# MAGIC %md
# MAGIC # CVE Compass — Bronze
# MAGIC Load uploaded raw JSON from a Volume into Delta tables. No cleaning or matching.
# MAGIC
# MAGIC Expected volume layout:
# MAGIC - `/Volumes/workspace/cve_compass/raw/nvd/window_page_0.json`
# MAGIC - `/Volumes/workspace/cve_compass/raw/nvd/window_page_1.json`
# MAGIC - `/Volumes/workspace/cve_compass/raw/synthetic/assets500.json`
# MAGIC - `/Volumes/workspace/cve_compass/raw/synthetic/installed_software1396.json`
# MAGIC - `/Volumes/workspace/cve_compass/raw/synthetic/patches_records9773.json`

# COMMAND ----------

RAW = "/Volumes/workspace/cve_compass/raw"
SCHEMA = "workspace.cve_compass"

# COMMAND ----------

# NVD pages (still nested; one row per file)
nvd_page_0 = spark.read.option("multiLine", True).json(f"{RAW}/nvd/window_page_0.json")
nvd_page_1 = spark.read.option("multiLine", True).json(f"{RAW}/nvd/window_page_1.json")

nvd_page_0.write.mode("overwrite").saveAsTable(f"{SCHEMA}.bronze_nvd_page_0")
nvd_page_1.write.mode("overwrite").saveAsTable(f"{SCHEMA}.bronze_nvd_page_1")

# COMMAND ----------

# Synthetic company data
assets = spark.read.option("multiLine", True).json(f"{RAW}/synthetic/assets500.json")
software = spark.read.option("multiLine", True).json(f"{RAW}/synthetic/installed_software1396.json")
patches = spark.read.option("multiLine", True).json(f"{RAW}/synthetic/patches_records9773.json")

assets.write.mode("overwrite").saveAsTable(f"{SCHEMA}.bronze_assets")
software.write.mode("overwrite").saveAsTable(f"{SCHEMA}.bronze_installed_software")
patches.write.mode("overwrite").saveAsTable(f"{SCHEMA}.bronze_patches")

# COMMAND ----------

print("bronze_assets:", spark.table(f"{SCHEMA}.bronze_assets").count())
print("bronze_installed_software:", spark.table(f"{SCHEMA}.bronze_installed_software").count())
print("bronze_patches:", spark.table(f"{SCHEMA}.bronze_patches").count())
print("bronze_nvd_page_0:", spark.table(f"{SCHEMA}.bronze_nvd_page_0").count())
print("bronze_nvd_page_1:", spark.table(f"{SCHEMA}.bronze_nvd_page_1").count())
