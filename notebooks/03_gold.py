# Databricks notebook source
# MAGIC %md
# MAGIC # CVE Compass — Gold
# MAGIC Match Silver CVE products to installed software, check version ranges,
# MAGIC join assets/patches/scores, assign priority, save gold_exposures.
# MAGIC Target: 18,056 exposures, 470 assets, 37 patch_now (same as local pipeline).

# COMMAND ----------

from pyspark.sql.functions import (
    coalesce,
    col,
    lit,
    split,
    transform,
    when,
)

SCHEMA = "workspace.cve_compass"


def version_array(column_name):
    """Turn "8.22.0" into [8, 22, 0] so versions compare as numbers, not text."""
    return transform(split(col(column_name), r"\."), lambda part: part.cast("int"))

# COMMAND ----------

assets_df = spark.table(f"{SCHEMA}.silver_assets")
softwares_df = spark.table(f"{SCHEMA}.silver_installed_software")
patches_df = spark.table(f"{SCHEMA}.silver_patches")
cve_products_df = spark.table(f"{SCHEMA}.silver_cve_products")
cve_scores_df = spark.table(f"{SCHEMA}.silver_cve_scores")

# COMMAND ----------

# Pair each CVE product with every machine that has that product installed
candidates_df = cve_products_df.join(
    softwares_df,
    (cve_products_df.vendor == softwares_df.software_vendor)
    & (cve_products_df.product == softwares_df.software_name),
    "inner",
)

# COMMAND ----------

installed = version_array("installed_version")

in_range = (
    (col("versionStartIncluding").isNull() | (installed >= version_array("versionStartIncluding")))
    & (col("versionEndIncluding").isNull() | (installed <= version_array("versionEndIncluding")))
    & (col("versionEndExcluding").isNull() | (installed < version_array("versionEndExcluding")))
)

is_exact = ~col("cpe_version").isin("*", "-")

vulnerable_matches_df = candidates_df.filter(
    (is_exact & (col("installed_version") == col("cpe_version")))
    | (~is_exact & in_range)
)

exposures_df = vulnerable_matches_df.dropDuplicates(
    ["asset_id", "cve_id", "vendor", "product"]
)

# COMMAND ----------

enriched_df = (
    exposures_df
    .join(cve_scores_df, "cve_id", "left")
    .join(assets_df, "asset_id", "inner")
)

enriched_df = (
    enriched_df
    .join(patches_df, ["asset_id", "cve_id"], "left")
    .withColumn("patch_status", coalesce(col("patch_status"), lit("open")))
)

prioritized_df = enriched_df.withColumn(
    "priority",
    when(col("patch_status") == "patched", "done")
    .when(
        (col("patch_status") == "open")
        & (col("base_severity") == "CRITICAL")
        & (col("internet_exposed") == True)
        & (col("business_criticality") == "high"),
        "patch_now",
    )
    .otherwise("review"),
)

final_df = prioritized_df.select(
    "asset_id",
    "cve_id",
    col("vendor").alias("software_vendor"),
    col("product").alias("software_name"),
    "installed_version",
    "hostname",
    "device_type",
    "business_criticality",
    "internet_exposed",
    "base_score",
    "base_severity",
    "score_source",
    "patch_status",
    "priority",
)

final_df.write.mode("overwrite").saveAsTable(f"{SCHEMA}.gold_exposures")

# COMMAND ----------

print("exposures found:", final_df.count())
print("assets affected:", final_df.select("asset_id").distinct().count())
final_df.groupBy("priority").count().show()
final_df.groupBy("patch_status").count().show()
