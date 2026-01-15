"""
Anomaly Detector

High-level orchestrator that:
1. Ingests logs from multiple sources
2. Normalizes data
3. runs Rule Engine
4. Triggers Alerts
"""

from typing import List, Dict, Any
from pathlib import Path
import json

from ..utils.logger import get_logger
from ..parsers.nginx_parser import NginxParser
from ..parsers.firewall_parser import FirewallParser
from ..parsers.windows_event_parser import WindowsEventParser
from .rule_engine import RuleEngine, Alert
from ..utils.alerting import AlertHandler
from ..enrichment.ti_client import TIClient
from ..response.orchestrator import ResponseOrchestrator


class AnomalyDetector:
    """Orchestrator for SOC anomaly detection."""
    
    def __init__(self, settings_file: str = "config/settings.json"):
        """
        Initialize anomaly detector.
        
        Args:
            settings_file: Path to settings file
        """
        self.logger = get_logger("detection.anomaly_detector")
        self.settings = self._load_settings(settings_file)
        
        # Initialize components
        self.rule_engine = RuleEngine()
        self.alert_handler = AlertHandler()
        self.ti_client = TIClient()
        self.response_orchestrator = ResponseOrchestrator()
        
    def _load_settings(self, settings_file: str) -> Dict[str, Any]:
        """Load application settings."""
        try:
            with open(settings_file, 'r') as f:
                return json.load(f)
        except Exception as e:
            self.logger.error(f"Failed to load settings: {e}")
            return {}
            
    def run(self):
        """Run the full detection workflow."""
        self.logger.info("Starting Anomaly Detection Scan...")
        
        # 1. Parse Logs
        all_entries = []
        log_sources = self.settings.get('log_sources', {})
        
        if log_sources.get('nginx', {}).get('enabled'):
            path = log_sources['nginx']['path']
            parser = NginxParser(path)
            try:
                entries = parser.parse()
                all_entries.extend(entries)
            except Exception as e:
                self.logger.error(f"Nginx parsing failed: {e}")
                
        if log_sources.get('firewall', {}).get('enabled'):
            path = log_sources['firewall']['path']
            parser = FirewallParser(path)
            try:
                entries = parser.parse()
                all_entries.extend(entries)
            except Exception as e:
                self.logger.error(f"Firewall parsing failed: {e}")
                
        if log_sources.get('windows_events', {}).get('enabled'):
            path = log_sources['windows_events']['path']
            parser = WindowsEventParser(path)
            try:
                entries = parser.parse()
                all_entries.extend(entries)
            except Exception as e:
                self.logger.error(f"Windows parsing failed: {e}")
        
        self.logger.info(f"Total log entries collected: {len(all_entries)}")
        
        # 2. Run Detection
        alerts = self.rule_engine.run_on_entries(all_entries)
        
        self.logger.info(f"Detection complete. Alerts generated: {len(alerts)}")
        
        # 3. Enrich Alerts
        self.logger.info("Enriching alerts with Threat Intelligence...")
        for alert in alerts:
            if alert.source_ip:
                try:
                    ti_data = self.ti_client.get_ip_reputation(alert.source_ip)
                    # Add TI data to alert evidence or a dedicated field
                    # For now, we'll append to evidence for visibility
                    alert.evidence.append({'type': 'ti_enrichment', 'data': ti_data})
                    
                    # Update severity if TI confirms malicious
                    if ti_data.get('verdict') == 'malicious' and alert.severity != 'CRITICAL':
                        alert.message += f" [Confirmed Malicious by TI: Score {ti_data.get('aggregate_score')}]"
                        if alert.severity == 'LOW':
                            alert.severity = 'MEDIUM'
                        elif alert.severity == 'MEDIUM':
                            alert.severity = 'HIGH'
                            
                except Exception as e:
                    self.logger.error(f"Failed to enrich alert {alert.rule_id}: {e}")
        
        # 4. Execute Response Actions
        self.logger.info("Executing automated response actions...")
        for alert in alerts:
            # Find the rule config for this alert
            rule_config = next((r for r in self.rule_engine.rules if r['id'] == alert.rule_id), {})
            if rule_config:
                self.response_orchestrator.handle_alert(alert, rule_config)
                
        # 5. Handle Alerts (Notification)
        for alert in alerts:
            self.alert_handler.send_alert(alert)
            
        return alerts


if __name__ == "__main__":
    detector = AnomalyDetector()
    detector.run()
