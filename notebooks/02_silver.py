# Databricks notebook source
# MAGIC %md
# MAGIC # CVE Compass — Silver
# MAGIC Clean company tables and flatten nested NVD JSON into matchable product rows + CVSS scores.
# MAGIC Reads Bronze Delta tables; writes Silver Delta tables.

# COMMAND ----------

from pyspark.sql.functions import (
    coalesce,
    col,
    explode,
    filter as filter_array,
    lit,
    split,
    try_element_at,
)

SCHEMA = "workspace.cve_compass"

# COMMAND ----------

# Company data: Bronze → Silver (same rows, clean tables)
spark.table(f"{SCHEMA}.bronze_assets") \
    .write.mode("overwrite").saveAsTable(f"{SCHEMA}.silver_assets")

spark.table(f"{SCHEMA}.bronze_installed_software") \
    .write.mode("overwrite").saveAsTable(f"{SCHEMA}.silver_installed_software")

spark.table(f"{SCHEMA}.bronze_patches") \
    .write.mode("overwrite").saveAsTable(f"{SCHEMA}.silver_patches")

# COMMAND ----------

# Explode each NVD page on its own, then combine.
# The two bronze pages can have slightly different nested schemas
# (e.g. versions.changes on one page only).
vulns_df = (
    spark.table(f"{SCHEMA}.bronze_nvd_page_0")
    .select(explode("vulnerabilities").alias("vuln"))
    .unionByName(
        spark.table(f"{SCHEMA}.bronze_nvd_page_1")
        .select(explode("vulnerabilities").alias("vuln")),
        allowMissingColumns=True,
    )
)

# COMMAND ----------

configs_df = vulns_df.select(
    col("vuln.cve.id").alias("cve_id"),
    col("vuln.cve.vulnStatus").alias("vuln_status"),
    explode("vuln.cve.configurations").alias("config"),
)

nodes_df = configs_df.select(
    "cve_id",
    "vuln_status",
    explode("config.nodes").alias("node"),
)

cpe_matches_df = nodes_df.select(
    "cve_id",
    "vuln_status",
    explode("node.cpeMatch").alias("cpe_match"),
)

vulnerable_df = cpe_matches_df.filter(
    (col("cpe_match.vulnerable") == True) & (col("vuln_status") != "Rejected")
)

parts = split(col("cpe_match.criteria"), ":")
cve_products_df = vulnerable_df.select(
    "cve_id",
    parts[3].alias("vendor"),
    parts[4].alias("product"),
    parts[5].alias("cpe_version"),
    "cpe_match.versionStartIncluding",
    "cpe_match.versionEndIncluding",
    "cpe_match.versionEndExcluding",
)

cve_products_df.write.mode("overwrite").saveAsTable(f"{SCHEMA}.silver_cve_products")

# COMMAND ----------

# CVSS v3.1 score per CVE: Primary (NVD) first, else Secondary (vendor/CNA)
cvss_v31 = col("vuln.cve.metrics.cvssMetricV31")
primary = try_element_at(filter_array(cvss_v31, lambda m: m.type == "Primary"), lit(1))
secondary = try_element_at(filter_array(cvss_v31, lambda m: m.type == "Secondary"), lit(1))
chosen_metric = coalesce(primary, secondary)

cve_scores_df = vulns_df.select(
    col("vuln.cve.id").alias("cve_id"),
    chosen_metric.cvssData.baseScore.alias("base_score"),
    chosen_metric.cvssData.baseSeverity.alias("base_severity"),
    chosen_metric.type.alias("score_source"),
)

cve_scores_df.write.mode("overwrite").saveAsTable(f"{SCHEMA}.silver_cve_scores")

# COMMAND ----------

print("silver_assets:", spark.table(f"{SCHEMA}.silver_assets").count())
print("silver_installed_software:", spark.table(f"{SCHEMA}.silver_installed_software").count())
print("silver_patches:", spark.table(f"{SCHEMA}.silver_patches").count())
print("silver_cve_products:", spark.table(f"{SCHEMA}.silver_cve_products").count())
print("silver_cve_scores:", spark.table(f"{SCHEMA}.silver_cve_scores").count())
print(
    "unique_cves_in_products:",
    spark.table(f"{SCHEMA}.silver_cve_products").select("cve_id").distinct().count(),
)
