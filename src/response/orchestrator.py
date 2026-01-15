"""
Response Orchestrator

Coordinates the full response workflow:
1. Receives alerts from detection engine
2. Determines required response actions based on rules
3. Invokes ActionHandler to execute actions
"""

from typing import List, Dict, Any

from ..utils.logger import get_logger
from ..detection.rule_engine import Alert
from .action_handler import ActionHandler


class ResponseOrchestrator:
    """Orchestrates automated responses to security alerts."""
    
    def __init__(self):
        """Initialize orchestrator."""
        self.logger = get_logger("response.orchestrator")
        self.action_handler = ActionHandler()
        
    def handle_alert(self, alert: Alert, rule_config: Dict[str, Any]):
        """
        Determine and execute response actions for an alert.
        
        Args:
            alert: The alert object
            rule_config: Configuration dict for the rule that triggered the alert
        """
        # Get actions defined for this rule
        actions = rule_config.get('actions', [])
        
        if not actions:
            return
            
        self.logger.info(f"Processing response for alert {alert.rule_id}: {actions}")
        
        # execution
        # We need to map rule actions to handler methods
        # In alert_rules.json, actions are like ["alert", "block_ip"]
        
        valid_actions = []
        for action in actions:
            if action == 'alert':
                continue # Handled by alerting system
            elif action == 'enrich_ti':
                continue # Handled by detection engine
            elif action == 'notify_soc':
                continue # Handled by alerting (email)
            else:
                valid_actions.append(action)
                
        if valid_actions:
            self.action_handler.execute_actions(alert, valid_actions)


if __name__ == "__main__":
    orchestrator = ResponseOrchestrator()
    print("Response Orchestrator initialized.")
