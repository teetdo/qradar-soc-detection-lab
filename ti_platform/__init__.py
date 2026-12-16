"""SOC Threat Intelligence & IOC Investigation Platform.

Stage 1 (IOC Extraction MVP): read QRadar CSV/JSON exports, extract and
validate IPv4 / domain / hash indicators, de-duplicate them and export JSON
and CSV. No external API is called in this stage.

Stage 2 (Threat Intelligence Enrichment): query VirusTotal and AbuseIPDB
for public indicators, with caching, rate limiting and explicit UNKNOWN /
NOT_APPLICABLE statuses instead of guessed verdicts.
"""

__version__ = "0.2.0"
