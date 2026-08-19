# SOC Threat Telemetry Tools

A collection of production-grade automation scripts designed to augment Level 1 and Level 2 Security Operations Center (SOC) workflows. 

These tools are built to accelerate incident response times by automating repetitive threat intelligence gathering, allowing analysts to focus on complex, high-level anomaly investigation.

## Current Tools

### AbuseIPDB Reputation Checker (`abuseipdb_checker.py`)
An automated telemetry script that ingests a list of suspicious IP addresses and queries the AbuseIPDB API v2 to retrieve risk scores, ISP data, and historical report metrics.

**Features:**
*   **Batch Processing:** Ingests large `.txt` files of extracted IPs, automatically stripping duplicates and empty lines.
*   **Secure Credential Management:** Utilizes environment variables (`.env`) to prevent hardcoded API secrets.
*   **Visual Triage:** Implements `colorama` for color-coded terminal output, instantly highlighting critical threats (Red) versus benign traffic (Green).
*   **Progress Tracking:** Uses `tqdm` to provide visual progress bars during massive batch queries.

## Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/Amr-Moussa-Ibrahim/soc-threat-telemetry-tools.git](https://github.com/Amr-Moussa-Ibrahim/soc-threat-telemetry-tools.git)
   cd soc-threat-telemetry-tools
