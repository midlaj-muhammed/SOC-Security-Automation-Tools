"""
Report Generator

Generates comprehensive security reports:
- HTML Summary (with charts/tables logic)
- JSON Export
- Text Summary
"""

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any
import pandas as pd

from ..utils.logger import get_logger
from ..detection.rule_engine import Alert


class ReportGenerator:
    """Generates security reports from alerts and log data."""
    
    def __init__(self, output_dir: str = "data/reports"):
        """
        Initialize report generator.
        
        Args:
            output_dir: Directory to save reports
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.logger = get_logger("reporting.generator")
        
    def generate_daily_report(self, alerts: List[Alert], date: datetime = None) -> str:
        """
        Generate a daily security report.
        
        Args:
            alerts: List of alerts
            date: Report date (default: today)
            
        Returns:
            Path to generated report
        """
        if date is None:
            date = datetime.now()
            
        date_str = date.strftime("%Y-%m-%d")
        report_path = self.output_dir / f"security_report_{date_str}.html"
        json_path = self.output_dir / f"security_report_{date_str}.json"
        
        # Convert alerts to DataFrame
        alert_dicts = [self._alert_to_dict(a) for a in alerts]
        df = pd.DataFrame(alert_dicts)
        
        # Calculate stats
        total_alerts = len(alerts)
        if total_alerts > 0:
            severity_counts = df['severity'].value_counts().to_dict()
            top_rules = df['rule_name'].value_counts().head(5).to_dict()
            top_sources = df['source_ip'].value_counts().head(5).to_dict()
        else:
            severity_counts = {}
            top_rules = {}
            top_sources = {}
            
        # Generate JSON Report
        report_data = {
            'date': date_str,
            'generated_at': datetime.now().isoformat(),
            'statistics': {
                'total_alerts': total_alerts,
                'by_severity': severity_counts,
                'top_rules': top_rules,
                'top_sources': top_sources
            },
            'alerts': alert_dicts
        }
        
        with open(json_path, 'w') as f:
            json.dump(report_data, f, indent=2)
            
        # Generate HTML Report
        html_content = self._generate_html(report_data)
        with open(report_path, 'w') as f:
            f.write(html_content)
            
        self.logger.info(f"Generated reports: {report_path}, {json_path}")
        return str(report_path)
    
    def _alert_to_dict(self, alert: Alert) -> Dict[str, Any]:
        """Convert Alert object to dictionary."""
        return {
            'rule_id': alert.rule_id,
            'rule_name': alert.rule_name,
            'severity': alert.severity,
            'message': alert.message,
            'source_ip': alert.source_ip,
            'timestamp': alert.timestamp
        }
        
    def _generate_html(self, data: Dict[str, Any]) -> str:
        """Generate HTML content."""
        stats = data['statistics']
        
        # Severity badges CSS
        css = """
        body { font-family: monospace, sans-serif; line-height: 1.6; max-width: 1200px; margin: 0 auto; padding: 20px; color: #333; }
        h1, h2, h3 { color: #2c3e50; }
        .header { background: #f8f9fa; padding: 20px; border-radius: 5px; margin-bottom: 20px; border-left: 5px solid #2c3e50; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin-bottom: 30px; }
        .stat-card { background: white; padding: 15px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }
        .stat-value { font-size: 2em; font-weight: bold; color: #2980b9; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #f2f2f2; }
        .severity-high { background-color: #e74c3c; color: white; padding: 3px 8px; border-radius: 3px; font-size: 0.8em; }
        .severity-medium { background-color: #f39c12; color: white; padding: 3px 8px; border-radius: 3px; font-size: 0.8em; }
        .severity-low { background-color: #3498db; color: white; padding: 3px 8px; border-radius: 3px; font-size: 0.8em; }
        """
        
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>SOC Security Report - {data['date']}</title>
            <style>{css}</style>
        </head>
        <body>
            <div class="header">
                <h1>Security Automation Report</h1>
                <p>Date: {data['date']}</p>
                <p>Generated: {data['generated_at']}</p>
            </div>
            
            <div class="stats-grid">
                <div class="stat-card">
                    <h3>Total Alerts</h3>
                    <div class="stat-value">{stats['total_alerts']}</div>
                </div>
                <div class="stat-card">
                    <h3>By Severity</h3>
                    <ul>
                    {''.join(f'<li>{k}: {v}</li>' for k, v in stats['by_severity'].items())}
                    </ul>
                </div>
                <div class="stat-card">
                    <h3>Top Attackers</h3>
                    <ul>
                    {''.join(f'<li>{k}: {v}</li>' for k, v in stats['top_sources'].items())}
                    </ul>
                </div>
            </div>
            
            <h2>Alert Details</h2>
            <table>
                <tr>
                    <th>Time</th>
                    <th>Severity</th>
                    <th>Rule</th>
                    <th>Source IP</th>
                    <th>Message</th>
                </tr>
        """
        
        for alert in data['alerts']:
            sev_class = f"severity-{alert['severity'].lower()}"
            html += f"""
                <tr>
                    <td>{alert['timestamp']}</td>
                    <td><span class="{sev_class}">{alert['severity']}</span></td>
                    <td>{alert['rule_name']}</td>
                    <td>{alert['source_ip']}</td>
                    <td>{alert['message']}</td>
                </tr>
            """
            
        html += """
            </table>
        </body>
        </html>
        """
        return html


if __name__ == "__main__":
    # Test harness
    print("Testing ReportGenerator...")
    gen = ReportGenerator()
    
    # Mock alerts
    alerts = [
        Alert(
            rule_id="TEST-01", rule_name="Brute Force", severity="HIGH",
            message="Multiple failed logins", timestamp=datetime.now().isoformat(),
            source_ip="192.168.1.100"
        ),
        Alert(
            rule_id="TEST-02", rule_name="Port Scan", severity="MEDIUM",
            message="Sequential port access", timestamp=datetime.now().isoformat(),
            source_ip="10.0.0.5"
        )
    ]
    
    path = gen.generate_daily_report(alerts)
    print(f"Report generated: {path}")
