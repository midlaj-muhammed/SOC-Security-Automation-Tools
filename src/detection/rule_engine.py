"""
Rule Engine

Core engine that processes logs against defined security rules.
Supports:
- Threshold-based detection
- Pattern matching
- Time-window analysis
- Stateful detection (counters)
"""

import json
import re
from typing import Dict, List, Optional, Any, Callable
from datetime import datetime, timedelta
from pathlib import Path
from dataclasses import dataclass, field
from collections import defaultdict

from ..utils.logger import get_logger


@dataclass
class Alert:
    """Security alert data class."""
    rule_id: str
    rule_name: str
    severity: str
    message: str
    timestamp: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    log_entry: Dict[str, Any] = field(default_factory=dict)
    evidence: List[Dict[str, Any]] = field(default_factory=list)


class RuleEngine:
    """
    Detection rule engine.
    Loads rules and evaluates them against stream of log entries.
    """
    
    def __init__(self, rules_file: str = "config/alert_rules.json"):
        """
        Initialize rule engine.
        
        Args:
            rules_file: Path to rules configuration
        """
        self.rules_file = Path(rules_file)
        self.logger = get_logger("detection.rule_engine")
        self.rules = []
        self.state = {
            'counters': defaultdict(lambda: 0),
            'first_seen': defaultdict(datetime.now),
            'evidence': defaultdict(list),
        }
        self.alerts = []
        
        self.load_rules()
    
    def load_rules(self):
        """Load detection rules from configuration."""
        if not self.rules_file.exists():
            self.logger.warning(f"Rules file not found: {self.rules_file}")
            return
        
        try:
            with open(self.rules_file, 'r') as f:
                config = json.load(f)
                self.rules = config.get('rules', [])
                
            filtered_rules = [r for r in self.rules if r.get('enabled', True)]
            self.logger.info(
                f"Loaded {len(filtered_rules)} enabled rules from {self.rules_file}"
            )
        except Exception as e:
            self.logger.error(f"Failed to load rules: {str(e)}")
    
    def evaluate(self, entry: Dict[str, Any]) -> List[Alert]:
        """
        Evaluate a single log entry against all rules.
        
        Args:
            entry: Parsed log entry
            
        Returns:
            List of generated alerts (if any)
        """
        generated_alerts = []
        
        for rule in self.rules:
            if not rule.get('enabled', True):
                continue
            
            try:
                alert = self._check_rule(rule, entry)
                if alert:
                    generated_alerts.append(alert)
                    self.alerts.append(alert)
            except Exception as e:
                self.logger.error(
                    f"Error evaluating rule {rule.get('id')}: {str(e)}"
                )
        
        return generated_alerts
    
    def _check_rule(self, rule: Dict[str, Any], entry: Dict[str, Any]) -> Optional[Alert]:
        """
        Check specific rule against entry.
        
        Args:
            rule: Rule definition
            entry: Log entry
            
        Returns:
            Alert if rule triggers, None otherwise
        """
        conditions = rule.get('conditions', {})
        
        # 1. Filter by event type
        if conditions.get('event_type') != entry.get('event_type'):
            if conditions.get('event_type') != 'any':
                return None
        
        # 2. Check simple patterns (stateless)
        if not self._check_stateless_conditions(conditions, entry):
            return None
        
        # 3. Check stateful conditions (thresholds, time windows)
        if 'threshold' in conditions:
            return self._check_stateful_conditions(rule, entry)
        
        # If we got here and it's stateless, it's a match
        return self._create_alert(rule, entry, [entry])
    
    def _check_stateless_conditions(self, conditions: Dict[str, Any], entry: Dict[str, Any]) -> bool:
        """Check direct match conditions."""
        
        # Status code check
        if 'status_codes' in conditions:
            if entry.get('status_code') not in conditions['status_codes']:
                return None
        
        # Event ID check (Windows)
        if 'event_id' in conditions:
            if entry.get('event_id') != conditions['event_id']:
                return False
        
        # User Agent patterns
        if 'user_agent_patterns' in conditions:
            ua = entry.get('user_agent', '').lower()
            if not ua:
                return False
            matches = any(p.lower() in ua for p in conditions['user_agent_patterns'])
            if not matches:
                return False
        
        # URI patterns (SQLi, etc.)
        if 'uri_patterns' in conditions:
            uri = entry.get('url', '').lower()
            if not uri:
                return False
            matches = any(p.lower() in uri for p in conditions['uri_patterns'])
            if not matches:
                return False
                
        # Bytes threshold (single event)
        if 'bytes_sent_threshold' in conditions:
            if entry.get('bytes_sent', 0) < conditions['bytes_sent_threshold']:
                return False
        
        return True
    
    def _check_stateful_conditions(self, rule: Dict[str, Any], entry: Dict[str, Any]) -> Optional[Alert]:
        """Check threshold/time-window conditions."""
        conditions = rule['conditions']
        threshold = conditions.get('threshold', 1)
        window = conditions.get('time_window_minutes', 5)
        
        # Group key (e.g., source_ip)
        group_by = conditions.get('group_by')
        if not group_by:
            # Global counter if no grouping
            key = f"{rule['id']}:global"
        else:
            val = entry.get(group_by)
            if not val:
                return None
            key = f"{rule['id']}:{val}"
        
        # Update state
        now = datetime.now()
        
        # Prune old state if window expired
        first_seen = self.state['first_seen'].get(key)
        if first_seen and (now - first_seen) > timedelta(minutes=window):
            # Reset counter
            self.state['counters'][key] = 0
            self.state['evidence'][key] = []
            self.state['first_seen'][key] = now
        
        # Initialize if new
        if self.state['counters'][key] == 0:
            self.state['first_seen'][key] = now
        
        # Increment
        self.state['counters'][key] += 1
        self.state['evidence'][key].append(entry)
        
        # Check threshold
        if self.state['counters'][key] >= threshold:
            # Trigger alert
            evidence = self.state['evidence'][key]
            
            # Reset after alert to avoid noise (or implement cooldown)
            self.state['counters'][key] = 0
            self.state['evidence'][key] = []
            
            return self._create_alert(rule, entry, evidence)
        
        return None
    
    def _create_alert(self, rule: Dict[str, Any], entry: Dict[str, Any], evidence: List[Dict[str, Any]]) -> Alert:
        """Create Alert object."""
        return Alert(
            rule_id=rule['id'],
            rule_name=rule['name'],
            severity=rule.get('severity', 'MEDIUM'),
            message=rule.get('description', 'Security Rule Triggered'),
            timestamp=datetime.now().isoformat(),
            source_ip=entry.get('source_ip'),
            destination_ip=entry.get('destination_ip'),
            log_entry=entry,
            evidence=evidence
        )
    
    def run_on_entries(self, entries: List[Dict[str, Any]]) -> List[Alert]:
        """
        Run engine on a list of historical entries (for testing).
        Sorts by timestamp first if possible.
        """
        # Try to sort by timestamp
        try:
            sorted_entries = sorted(
                entries, 
                key=lambda x: x.get('timestamp') or ''
            )
        except Exception:
            sorted_entries = entries
            
        all_alerts = []
        for entry in sorted_entries:
            alerts = self.evaluate(entry)
            all_alerts.extend(alerts)
            
        return all_alerts

if __name__ == "__main__":
    # Test harness
    print("Testing RuleEngine...")
    engine = RuleEngine()
    
    # Mock entry for SQL Injection
    suspicious_entry = {
        'event_type': 'http_request',
        'source_ip': '1.2.3.4',
        'url': '/login?user=admin&pass=\' OR \'1\'=\'1',
        'method': 'GET',
        'timestamp': datetime.now().isoformat()
    }
    
    alerts = engine.evaluate(suspicious_entry)
    for alert in alerts:
        print(f"ALARM: {alert.rule_name} (Sev: {alert.severity})")
    
    if alerts:
        print("✅ Rule Engine test passed")
    else:
        print("❌ Rule Engine test failed")
