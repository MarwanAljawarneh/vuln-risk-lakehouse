# Silver Layer

The Silver layer transforms raw vulnerability datasets from Bronze into structured, validated, and deduplicated Delta tables for downstream analytics.

## CISA Known Exploited Vulnerabilities (KEV)

| Property | Value |
|---|---|
| Source Table | `vuln_lakehouse.bronze.kev_raw` |
| Target Table | `vuln_lakehouse.silver.kev_current` |
| Storage Format | Delta Lake |
| Processing Engine | PySpark |

### Implementation

The KEV transformation parses nested JSON payloads using an explicit Spark schema and expands vulnerability arrays into individual records with `explode()`.

The transformation standardizes column names, converts date fields to native `DATE` types, and retains all vulnerability attributes, CWE arrays, source-release metadata, and ingestion metadata.

Records are deduplicated by CVE identifier using a PySpark window function, prioritizing `date_released`, `ingested_at`, and `source_file`.

### Table Schema

| Column | Type | Description |
|---|---|---|
| `cve_id` | STRING | CVE identifier |
| `vendor` | STRING | Affected vendor or project |
| `product` | STRING | Affected product |
| `vulnerability_name` | STRING | Vulnerability name |
| `date_added` | DATE | Date added to the KEV catalog |
| `due_date` | DATE | CISA remediation due date |
| `ransomware_use` | STRING | Known ransomware campaign use |
| `cwes` | `ARRAY<STRING>` | Associated CWE identifiers |
| `forensic_triage` | STRING | Forensic triage requirement |
| `notes` | STRING | Source references and additional information |
| `required_action` | STRING | Recommended remediation actions |
| `short_description` | STRING | Vulnerability description |
| `catalog_version` | STRING | CISA catalog version |
| `date_released` | TIMESTAMP | CISA catalog release timestamp |
| `source_file` | STRING | Original Bronze source file |
| `ingested_at` | TIMESTAMP | Databricks ingestion timestamp |

### Data Quality and Deduplication

The initial transformation performs the following checks:

- CVE record count and identifier uniqueness
- Null checks for CVE identifiers and required dates
- CVE identifier format validation using a regular expression

Deduplication uses `ROW_NUMBER()` through a PySpark window partitioned by `cve_id`, retaining the latest source release for each vulnerability.

### Validation

The initial Silver transformation was validated using Databricks SQL:

```sql
SELECT
    COUNT(*) AS total_cves,
    COUNT(DISTINCT cve_id) AS unique_cves,
    COUNT(DISTINCT catalog_version) AS catalog_versions,
    MIN(date_released) AS earliest_release,
    MAX(date_released) AS latest_release
FROM vuln_lakehouse.silver.kev_current;
```

**Result:** 1,795 records, 1,795 unique CVEs, and one catalog release (`2026.11.24`).

**Data quality:** No null CVE identifiers, missing required dates, or invalid CVE identifier formats were identified in the initial snapshot.

![KEV Silver Validation](../../docs/screenshots/kev_silver_validation.png)