# SOC Security Automation Tools

A comprehensive Python-based security automation toolkit for Security Operations Center (SOC) operations. This suite provides automated log parsing, anomaly detection, threat intelligence enrichment, automated response actions, and security reporting.

## 🎯 Features

- **Multi-Format Log Parsing**: Support for Nginx/Apache, Firewall (Syslog), and Windows Event Logs
- **Intelligent Anomaly Detection**: Rule-based detection for brute-force attacks, port scanning, SQL injection, and more
- **Threat Intelligence Integration**: Automated enrichment using VirusTotal, AbuseIPDB, and ipinfo.io
- **Automated Response Actions**: IP blocking, account lockout, and traffic isolation with safety controls
- **Comprehensive Reporting**: Generate HTML, PDF, and JSON security reports
- **Modular Architecture**: Easy to extend and customize for specific SOC needs

## 🚀 Quick Start

### Prerequisites

- Python 3.8 or higher
- pip package manager
- Virtual environment (recommended)

### Installation

1. **Clone or navigate to the project directory**
   ```bash
   cd /home/midlaj/Documents/soc-security-automation
   ```

2. **Create and activate virtual environment**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure API keys**
   ```bash
   cp config/api_keys.json.template config/api_keys.json
   # Edit config/api_keys.json with your actual API keys
   ```

5. **Configure environment variables (optional)**
   ```bash
   cp .env.template .env
   # Edit .env with your configuration
   ```

### Basic Usage

```bash
# Run the main automation workflow
python main.py

# Parse specific log file
python -m src.parsers.nginx_parser data/sample_logs/nginx_access.log

# Generate security report
python -m src.reporting.report_generator --daily

# Run in dry-run mode (no actual response actions)
python main.py --dry-run
```

## 📁 Project Structure

```
soc-security-automation/
├── config/              # Configuration files
├── src/                 # Source code
│   ├── parsers/        # Log parsing modules
│   ├── detection/      # Anomaly detection engine
│   ├── enrichment/     # Threat intelligence integration
│   ├── response/       # Automated response actions
│   ├── reporting/      # Report generation
│   └── utils/          # Utility functions
├── data/               # Log files and reports
├── tests/              # Unit and integration tests
├── docs/               # Documentation
└── main.py            # Main entry point
```

## 🔧 Configuration

### Log Sources
Edit `config/settings.json` to configure log file paths and formats:
```json
{
  "log_sources": {
    "nginx": {
      "enabled": true,
      "path": "data/sample_logs/nginx_access.log"
    }
  }
}
```

### Detection Rules
Customize detection rules in `config/alert_rules.json`:
```json
{
  "rules": [
    {
      "id": "RULE-001",
      "name": "Brute Force Attack Detection",
      "threshold": 5,
      "time_window_minutes": 5
    }
  ]
}
```

### API Integration
Configure threat intelligence providers in `config/api_keys.json` (see template).

## 🧪 Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=src --cov-report=html

# Run specific test module
pytest tests/test_parsers.py -v
```

## 📊 Reporting

Generate automated security reports:

```bash
# Daily summary report
python -m src.reporting.report_generator --daily

# Weekly report
python -m src.reporting.report_generator --weekly

# Custom date range
python -m src.reporting.report_generator --start 2026-01-01 --end 2026-01-15
```

## 🛡️ Security Considerations

- **API Keys**: Never commit `config/api_keys.json` or `.env` to version control
- **Dry-Run Mode**: Always test response actions in dry-run mode first
- **Rate Limits**: Respect API rate limits for threat intelligence providers
- **Audit Logging**: All automated actions are logged for audit purposes

## 📚 Documentation

- [Architecture Overview](docs/architecture.md)
- [API Integration Guide](docs/api_integration.md)
- [User Guide](docs/user_guide.md)

## 🤝 Contributing

This is an industry training project. For questions or issues, contact the SOC team.

## 📝 License

Internal use only - Industry Training Project

## 🎓 Project Information

**Project**: Developing Security Automation Tools with Python for SOC Operations  
**Duration**: 135 hours  
**Objective**: Build practical automation tools for SOC efficiency and threat response

---

**Developed as part of SOC Security Automation Industry Training Project**
# SOC-Security-Automation-Tools
