"""
Alerting System

Handles distribution of security alerts to various channels:
- Console (standard output)
- File (alert log)
- Email (SMTP)
"""

import json
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional

from .logger import get_logger
from ..detection.rule_engine import Alert


class AlertHandler:
    """Handles alerting to multiple channels."""
    
    def __init__(self, config_file: str = "config/settings.json"):
        """
        Initialize alert handler.
        
        Args:
            config_file: Path to configuration file
        """
        self.logger = get_logger("utils.alerting")
        self.config = self._load_config(config_file)
        
        # Initialize channels
        self.alert_channels = {
            'console': self._alert_console,
            'file': self._alert_file,
            'email': self._alert_email
        }
    
    def _load_config(self, config_file: str) -> Dict[str, Any]:
        """Load alerting configuration."""
        try:
            with open(config_file, 'r') as f:
                settings = json.load(f)
                return settings.get('alerting', {})
        except Exception as e:
            self.logger.warning(f"Failed to load alerting config: {e}")
            return {}
    
    def send_alert(self, alert: Alert):
        """
        Send alert to all enabled channels.
        
        Args:
            alert: Alert object
        """
        for channel_name, handler in self.alert_channels.items():
            channel_config = self.config.get(channel_name, {})
            if channel_config.get('enabled', False):
                try:
                    handler(alert, channel_config)
                except Exception as e:
                    self.logger.error(
                        f"Failed to send alert via {channel_name}: {e}"
                    )
    
    def _alert_console(self, alert: Alert, config: Dict[str, Any]):
        """Print alert to console."""
        # Severity colors
        colors = {
            'LOW': '\033[94m',      # Blue
            'MEDIUM': '\033[93m',   # Yellow
            'HIGH': '\033[91m',     # Red
            'CRITICAL': '\033[41m'  # Red background
        }
        reset = '\033[0m'
        
        sev_color = colors.get(alert.severity.upper(), '')
        
        print(f"\n{sev_color}[SECURITY ALERT] {alert.rule_name}{reset}")
        print(f"Severity: {alert.severity}")
        print(f"Message: {alert.message}")
        print(f"Source: {alert.source_ip}" if alert.source_ip else "")
        print(f"Time: {alert.timestamp}")
        print("-" * 50)
    
    def _alert_file(self, alert: Alert, config: Dict[str, Any]):
        """Append alert to log file."""
        log_path = Path(config.get('path', 'data/alerts.log'))
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        entry = {
            'timestamp': alert.timestamp,
            'rule_id': alert.rule_id,
            'rule_name': alert.rule_name,
            'severity': alert.severity,
            'message': alert.message,
            'source_ip': alert.source_ip,
            'destination_ip': alert.destination_ip,
            'evidence_count': len(alert.evidence)
        }
        
        with open(log_path, 'a') as f:
            f.write(json.dumps(entry) + '\n')
            
    def _alert_email(self, alert: Alert, config: Dict[str, Any]):
        """Send alert via email."""
        # Check if we have credentials (loaded from env usually, implementation pending)
        # For this simulated environment, we'll log that email would be sent
        recipients = config.get('recipients', [])
        if not recipients:
            return
            
        subject = f"[SOC ALERT] {alert.severity}: {alert.rule_name}"
        body = (
            f"Security Alert Triggered\n\n"
            f"Rule: {alert.rule_name} ({alert.rule_id})\n"
            f"Severity: {alert.severity}\n"
            f"Time: {alert.timestamp}\n\n"
            f"Message: {alert.message}\n"
            f"Source IP: {alert.source_ip}\n"
            f"Destination IP: {alert.destination_ip}\n\n"
            f"Evidence Count: {len(alert.evidence)}\n"
        )
        
        # In a real deployment, we would use smtplib here
        # For now, just log the action
        self.logger.info(
            f"Would send email to {', '.join(recipients)}: {subject}"
        )


if __name__ == "__main__":
    # Test harness
    print("Testing AlertSystem...")
    
    # Mock alert
    mock_alert = Alert(
        rule_id="TEST-001",
        rule_name="Test Alert System",
        severity="HIGH",
        message="This is a test alert",
        timestamp=datetime.now().isoformat(),
        source_ip="192.168.1.100"
    )
    
    handler = AlertHandler()
    handler.send_alert(mock_alert)
    print("✅ Alert sent to configured channels")
