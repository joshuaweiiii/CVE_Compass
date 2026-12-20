# CVE Compass in 2 Minutes

[← Back to repo](https://github.com/joshuaweiiii/CVE_Compass)

**The problem:** security teams get thousands of new vulnerabilities (CVEs) every week. Most don't affect their machines, and only a few are truly urgent.

**What I built:** a data pipeline that pulls one week of real CVEs from the National Vulnerability Database, matches them to a synthetic 500-machine company by product and version range, joins asset and patch data, and ranks every exposure.

**The result:** out of **18,056** exposures across **470** machines, the team gets a short list of **37** to patch immediately.

![Power BI Overview page](images/powerbi_overview.png)

## Built with

| Stage | Tools |
|---|---|
| Ingestion | Python, NVD API 2.0 (paginated, API key from env var) |
| Processing | Python, then rebuilt in **PySpark**, then **Databricks** Bronze / Silver / Gold Delta tables (all three match exactly) |
| Cloud | **Azure** Data Lake Storage Gen2 + **Data Factory** copy pipeline |
| Reporting | **Power BI** two-page dashboard |
| Quality | Data quality checks + **GitHub Actions** CI on every push |

## Key findings

- **Severity alone isn't priority.** Laptops and workstations have ~4,200 CRITICAL exposures, but none are urgent because they aren't internet-exposed, high-criticality machines. All 37 urgent items are on servers and VMs.
- **Four CVEs make up the entire urgent list**, led by an n8n vulnerability (CVSS 9.9) on 17 servers and VMs.
- **Only 26% of new CVEs could be matched**, because NVD adds product data only after analyst review.
- **Most severity scores come from vendors, not NVD**, so the pipeline falls back to vendor scores when NVD hasn't scored a CVE.

## Limitations

Company data is synthetic. Platform conditions (e.g. "Chrome on Windows only") and letter versions (e.g. `1.0.2k`) aren't handled yet. Azure SQL couldn't be created on the student subscription, so ADLS serves the final data instead.
