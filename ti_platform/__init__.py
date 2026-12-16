"""SOC Threat Intelligence & IOC Investigation Platform.

Stage 1 (IOC Extraction MVP): read QRadar CSV/JSON exports, extract and
validate IPv4 / domain / hash indicators, de-duplicate them and export JSON
and CSV. No external API is called in this stage.
"""

__version__ = "0.1.0"
