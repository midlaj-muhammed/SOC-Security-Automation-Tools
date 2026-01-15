# SOC Security Automation - User Guide

## Overview

This toolkit provides automated security log analysis, threat detection, and response capabilities. It parses logs from various sources (Nginx, Firewall, Windows Events), detects anomalies using configurable rules, enriches alerts with Threat Intelligence, and handles automated responses.

## 🚀 Quick Start

1. **Installation**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configuration**
   - Copy `config/api_keys.json.template` to `config/api_keys.json` and add your API keys.
   - Edit `config/settings.json` to configure log sources and response actions.
   - Edit `config/alert_rules.json` to customize detection rules.

3. **Running the Automation**
   ```bash
   python main.py
   ```

## 🛠️ Modules

### 1. Log Parsing
Supported formats:
- **Nginx/Apache**: Combined log format
- **Firewall**: Syslog format (e.g., `Apr 15 10:30:00 firewall kernel: ...`)
- **Windows Events**: Exported CSV from Event Viewer (Security log)

To parse a specific log manually:
```bash
python -m src.parsers.nginx_parser path/to/access.log
```

### 2. Anomaly Detection
The engine checks logic using `config/alert_rules.json`.
Supported conditions:
- **Stateless**: User-agent matching, Status codes, IP blacklists
- **Stateful**: Thresholds (e.g., 5 failures in 5 mins), Time windows

### 3. Threat Intelligence
Alerts with source IPs are automatically queried against:
- **AbuseIPDB**: Checks for abuse reports
- **VirusTotal**: Checks for malicious history
- **IPInfo**: Geolocation and ASN details

Results are cached in `data/ti_cache.db` for 24 hours (configurable).

### 4. Automated Response
Actions can be configured in `config/alert_rules.json`.
Available actions:
- `alert`: Log to console/file
- `block_ip`: Block via iptables (Dry-run by default)
- `lock_account`: Lock user account (Windows/Active Directory)
- `isolate_host`: Move to quarantine VLAN

**Safety Mode**: By default, `dry_run` is set to `true` in `settings.json`. No actual changes will be made to systems until this is disabled.

### 5. Reporting
Reports are generated in `data/reports/`.
- **HTML**: Visual summary with charts and tables
- **JSON**: Machine-readable format for integration

## 🧪 Testing

Run the test suite:
```bash
pytest tests/
```

Generate sample data:
```bash
python data/sample_logs/generate_logs.py
```

## 🔍 Troubleshooting

**Parse Errors**: Check `src/utils/logger.py` logs or console output for line numbers and error details. Ensure logs match expected formats.

**API Errors**: Verify API keys and internet connectivity. Check `data/ti_cache.db` if stale data is returned.

**Permission Errors**: Running responses (like iptables) requires root/sudo privileges. Ensure the script is run with appropriate permissions if `dry_run` is false.
