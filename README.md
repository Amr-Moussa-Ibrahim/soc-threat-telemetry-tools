# SOC Threat Telemetry Tools

This repository contains a set of Python scripts built to automate routine IP triage and threat intelligence gathering for SOC analysts. The goal is to speed up the incident response process by reducing manual API lookups and data formatting.

## Included Tools

### 1. AbuseIPDB Checker (`abuseipdb_checker.py`)
A script to batch-process suspicious IP addresses against the AbuseIPDB API v2.
* Processes large `.txt` files containing IP addresses (handles duplicates and empty lines).
* Outputs color-coded terminal results for quick visual triage.
* Displays a progress bar for large lists.

### 2. VirusTotal IP Checker (`vt_ip_checker.py`)
Queries the VirusTotal API v3 to retrieve reputation scores, vendor consensus, and community votes.
* Pulls security vendor flags (malicious/suspicious/clean).
* Implements execution delays to comply with VirusTotal's free-tier rate limits (4 requests per minute).

### 3. IP Subnet Consolidator (`IP_subnet_maker.py`)
A networking script that takes a raw list of IP addresses and groups them into optimized CIDR subnets.
* Automatically filters out known major tech infrastructure (AWS, Google, Apple) to prevent accidental blocking of legitimate services.
* Outputs a clean text file of CIDR blocks that can be directly imported into firewall blocklists or SIEM rules.

## Setup

1. Clone the repository:
```bash
git clone [https://github.com/Amr-Moussa-Ibrahim/soc-threat-telemetry-tools.git](https://github.com/Amr-Moussa-Ibrahim/soc-threat-telemetry-tools.git)
cd soc-threat-telemetry-tools
