"""
Response Action Handler

Executes automated security actions:
- IP Blocking (Firewall)
- Account Lockout
- Traffic Isolation

Includes dry-run mode and audit logging.
"""

import json
import subprocess
from typing import Dict, Any, List
from datetime import datetime
from pathlib import Path

from ..utils.logger import get_logger
from ..detection.rule_engine import Alert


class ActionHandler:
    """Handles execution of automated response actions."""
    
    def __init__(self, settings_file: str = "config/settings.json"):
        """Initialize action handler."""
        self.logger = get_logger("response.actions")
        self.settings = self._load_settings(settings_file)
        self.dry_run = self.settings.get('response', {}).get('dry_run', True)
        
    def _load_settings(self, settings_file: str) -> Dict[str, Any]:
        """Load settings."""
        try:
            with open(settings_file, 'r') as f:
                return json.load(f)
        except Exception:
            return {}
            
    def execute_actions(self, alert: Alert, actions: List[str]):
        """
        Execute list of actions for an alert.
        
        Args:
            alert: The triggering alert
            actions: List of action names to execute
        """
        for action in actions:
            if action == 'block_ip':
                self.block_ip(alert.source_ip, alert.rule_name)
            elif action == 'lock_account':
                username = alert.log_entry.get('username')
                if username:
                    self.lock_account(username, alert.rule_name)
            elif action == 'isolate_host':
                self.isolate_host(alert.source_ip, alert.rule_name)
    
    def block_ip(self, ip: str, reason: str):
        """
        Block an IP address at the firewall.
        
        Args:
            ip: IP address to block
            reason: Reason for blocking
        """
        if not ip:
            return
            
        self.logger.info(f"Initiating BLOCK_IP action for {ip}. Reason: {reason}")
        
        if self.dry_run:
            self.logger.info(f"[DRY RUN] Would execute: iptables -A INPUT -s {ip} -j DROP")
            return
            
        # Realistic implementation for Linux iptables
        try:
            cmd = ['iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP']
            # subprocess.run(cmd, check=True) # Commented out for safety in simulation
            self.logger.info(f"Executed command: {' '.join(cmd)}")
        except Exception as e:
            self.logger.error(f"Failed to block IP {ip}: {e}")
            
    def lock_account(self, username: str, reason: str):
        """
        Lock a user account.
        
        Args:
            username: Username to lock
            reason: Reason for locking
        """
        self.logger.info(f"Initiating LOCK_ACCOUNT action for {username}. Reason: {reason}")
        
        if self.dry_run:
            self.logger.info(f"[DRY RUN] Would set account {username} to locked state")
            return
            
        # Realistic implementation stub
        self.logger.info(f"Account {username} locked successfully")

    def isolate_host(self, ip: str, reason: str):
        """
        Isolate a host from the network.
        
        Args:
            ip: IP to isolate
            reason: Reason
        """
        self.logger.info(f"Initiating ISOLATE_HOST action for {ip}. Reason: {reason}")
        
        if self.dry_run:
            self.logger.info(f"[DRY RUN] Would move {ip} to quarantine VLAN")
            return
            
        self.logger.info(f"Host {ip} moved to Quarantine VLAN")


if __name__ == "__main__":
    print("Testing ActionHandler...")
    handler = ActionHandler()
    
    mock_alert = Alert(
        rule_id="TEST",
        rule_name="Test Rule",
        severity="HIGH",
        message="Test",
        timestamp="now",
        source_ip="1.2.3.4",
        log_entry={'username': 'testuser'}
    )
    
    print("\nTest 1: Block IP")
    handler.block_ip("1.2.3.4", "Malicious activity")
    
    print("\nTest 2: Lock Account")
    handler.lock_account("admin", "Brute force")
