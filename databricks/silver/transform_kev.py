# Databricks notebook source
"""Transform CISA KEV Bronze snapshots into a structured Silver Delta table."""

from pyspark.sql import functions as F
from pyspark.sql import types as T
from pyspark.sql.window import Window
from delta.tables import DeltaTable

SOURCE_TABLE = "vuln_lakehouse.bronze.kev_raw"
TARGET_TABLE = "vuln_lakehouse.silver.kev_current"
CVE_PATTERN = r"^CVE-\d{4}-\d{4,}$"

# Read raw KEV snapshots from Bronze.
bronze_df = spark.table(SOURCE_TABLE)

# Define the structure of each vulnerability in the source JSON array.
kev_schema = T.ArrayType(
    T.StructType([
        T.StructField("cveID", T.StringType()),
        T.StructField("vendorProject", T.StringType()),
        T.StructField("product", T.StringType()),
        T.StructField("vulnerabilityName", T.StringType()),
        T.StructField("dateAdded", T.StringType()),
        T.StructField("dueDate", T.StringType()),
        T.StructField("knownRansomwareCampaignUse", T.StringType()),
        T.StructField("cwes", T.ArrayType(T.StringType())),
        T.StructField("forensicTriage", T.StringType()),
        T.StructField("notes", T.StringType()),
        T.StructField("requiredAction", T.StringType()),
        T.StructField("shortDescription", T.StringType()),
    ])
)

# Parse the nested vulnerability array and source-release metadata.
parsed_df = (
    bronze_df
    .withColumn(
        "vulnerabilities",
        F.from_json(
            F.get_json_object("raw_json", "$.vulnerabilities"),
            kev_schema,
        ),
    )
    .withColumn(
        "catalog_version",
        F.get_json_object("raw_json", "$.catalogVersion"),
    )
    .withColumn(
        "date_released",
        F.to_timestamp(
            F.get_json_object("raw_json", "$.dateReleased"),
            "yyyy-MM-dd'T'HH:mm:ss.SSSX",
        ),
    )
)

# Create one row per CVE and select all source fields used in Silver.
exploded_df = parsed_df.withColumn(
    "vulnerability", F.explode("vulnerabilities")
)

silver_df = exploded_df.select(
    F.col("vulnerability.cveID").alias("cve_id"),
    F.col("vulnerability.vendorProject").alias("vendor"),
    F.col("vulnerability.product").alias("product"),
    F.col("vulnerability.vulnerabilityName").alias("vulnerability_name"),
    F.to_date("vulnerability.dateAdded").alias("date_added"),
    F.to_date("vulnerability.dueDate").alias("due_date"),
    F.col("vulnerability.knownRansomwareCampaignUse").alias("ransomware_use"),
    F.col("vulnerability.cwes").alias("cwes"),
    F.col("vulnerability.forensicTriage").alias("forensic_triage"),
    F.col("vulnerability.notes").alias("notes"),
    F.col("vulnerability.requiredAction").alias("required_action"),
    F.col("vulnerability.shortDescription").alias("short_description"),
    F.col("catalog_version"),
    F.col("date_released"),
    F.col("source_file"),
    F.col("ingested_at"),
)

# Report the data-quality metrics checked during development.
quality_metrics = silver_df.select(
    F.count("*").alias("total_records"),
    F.countDistinct("cve_id").alias("unique_cves"),
    F.sum(F.col("cve_id").isNull().cast("int")).alias("null_cve_ids"),
    F.sum(F.col("date_added").isNull().cast("int")).alias("null_dates"),
    F.sum(F.col("due_date").isNull().cast("int")).alias("null_due_dates"),
)
display(quality_metrics)

invalid_cves_df = silver_df.filter(
    F.col("cve_id").isNull() | ~F.col("cve_id").rlike(CVE_PATTERN)
)
print("Invalid CVE IDs:", invalid_cves_df.count())

# Keep the newest release of each CVE; ingestion metadata breaks ties.
window_spec = Window.partitionBy("cve_id").orderBy(
    F.col("date_released").desc_nulls_last(),
    F.col("ingested_at").desc(),
    F.col("source_file").desc(),
)

deduplicated_df = (
    silver_df
    .withColumn("row_num", F.row_number().over(window_spec))
    .filter(F.col("row_num") == 1)
    .drop("row_num")
)

print("Records after deduplication:", deduplicated_df.count())

# Incrementally merge the latest KEV records into Silver.
target = DeltaTable.forName(spark, TARGET_TABLE)

(
    target.alias("t")
    .merge(
        deduplicated_df.alias("s"),
        "t.cve_id = s.cve_id",
    )
    .whenMatchedUpdateAll(
        condition="s.date_released > t.date_released",
    )
    .whenNotMatchedInsertAll()
    .execute()
)

print(f"Successfully merged into {TARGET_TABLE}")