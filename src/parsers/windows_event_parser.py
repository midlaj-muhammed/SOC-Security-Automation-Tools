"""
Windows Event Log Parser

Parses Windows Security Event Logs in CSV format.
Focuses on security events like logins, privilege escalation, etc.
"""

import csv
from typing import Dict, Optional, Any, List
from datetime import datetime
from pathlib import Path

from .base_parser import BaseParser
from ..utils.validators import is_valid_ip


class WindowsEventParser(BaseParser):
    """Parser for Windows Security Event Logs in CSV format."""
    
    # Important Windows Security Event IDs
    EVENT_DESCRIPTIONS = {
        4624: "Successful Login",
        4625: "Failed Login",
        4672: "Special Privileges Assigned",
        4648: "Logon with Explicit Credentials",
        4720: "User Account Created",
        4726: "User Account Deleted",
        4740: "User Account Locked Out",
        4767: "User Account Unlocked",
    }
    
    # Logon Types
    LOGON_TYPES = {
        2: "Interactive (console)",
        3: "Network",
        4: "Batch",
        5: "Service",
        7: "Unlock",
        8: "NetworkCleartext",
        9: "NewCredentials",
        10: "RemoteInteractive (RDP)",
        11: "CachedInteractive",
    }
    
    def __init__(self, log_file: str):
        """
        Initialize Windows Event parser.
        
        Args:
            log_file: Path to Windows Event Log CSV file
        """
        super().__init__(log_file, parser_name="WindowsEventParser")
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse is handled by parse() method for CSV files.
        This method is not used for CSV parsing.
        """
        # Not used for CSV parsing
        return None
    
    def parse(self) -> List[Dict[str, Any]]:
        """
        Parse the entire Windows Event Log CSV file.
        
        Returns:
            List of parsed log entries
        """
        self.logger.info(f"Parsing Windows Event Log: {self.log_file}")
        self.parsed_entries = []
        
        try:
            with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
                reader = csv.DictReader(f)
                
                for line_num, row in enumerate(reader, 1):
                    try:
                        parsed = self._parse_csv_row(row)
                        if parsed:
                            parsed['_line_number'] = line_num
                            parsed['_parser'] = self.parser_name
                            parsed['_timestamp_parsed'] = datetime.now().isoformat()
                            self.parsed_entries.append(parsed)
                    except Exception as e:
                        self.logger.warning(
                            f"Failed to parse line {line_num}: {str(e)}"
                        )
                        continue
            
            self.logger.info(
                f"Successfully parsed {len(self.parsed_entries)} entries "
                f"from {self.log_file}"
            )
            return self.parsed_entries
            
        except Exception as e:
            self.logger.error(f"Error reading log file: {str(e)}")
            raise
    
    def _parse_csv_row(self, row: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Parse a single CSV row.
        
        Args:
            row: CSV row as dictionary
            
        Returns:
            Parsed log entry or None if parsing fails
        """
        # Extract fields
        try:
            event_id = int(row.get('EventID', 0))
        except ValueError:
            return None
        
        timestamp_str = row.get('Timestamp', '')
        level = row.get('Level', '')
        source = row.get('Source', '')
        message = row.get('Message', '')
        username = row.get('Username', '')
        source_ip = row.get('SourceIP', '')
        
        try:
            logon_type = int(row.get('LogonType', 0))
        except ValueError:
            logon_type = 0
        
        # Validate IP if present
        if source_ip and not is_valid_ip(source_ip):
            self.logger.warning(f"Invalid IP address: {source_ip}")
            source_ip = ''
        
        # Parse timestamp
        try:
            timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            self.logger.warning(f"Invalid timestamp: {timestamp_str}")
            timestamp = None
        
        # Determine event type
        event_type = 'windows_event'
        if event_id in [4624, 4625]:
            event_type = 'failed_login' if event_id == 4625 else 'successful_login'
        
        return {
            'event_type': event_type,
            'timestamp': timestamp.isoformat() if timestamp else None,
            'event_id': event_id,
            'event_description': self.EVENT_DESCRIPTIONS.get(event_id, 'Unknown Event'),
            'level': level,
            'source': source,
            'message': message,
            'username': username,
            'source_ip': source_ip,
            'logon_type': logon_type,
            'logon_type_description': self.LOGON_TYPES.get(logon_type, 'Unknown'),
            'is_failed_login': event_id == 4625,
            'is_successful_login': event_id == 4624,
            'is_privilege_event': event_id == 4672,
            'is_rdp_login': logon_type == 10,
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get detailed statistics about parsed Windows Event Logs.
        
        Returns:
            Dictionary with statistics
        """
        base_stats = super().get_statistics()
        
        if not self.parsed_entries:
            return base_stats
        
        # Statistics
        event_ids = {}
        logon_types = {}
        unique_users = set()
        unique_ips = set()
        failed_logins = 0
        successful_logins = 0
        rdp_attempts = 0
        
        for entry in self.parsed_entries:
            # Event IDs
            event_id = entry.get('event_id', 0)
            event_ids[event_id] = event_ids.get(event_id, 0) + 1
            
            # Logon Types
            logon_type = entry.get('logon_type', 0)
            if logon_type:
                logon_types[logon_type] = logon_types.get(logon_type, 0) + 1
            
            # Users and IPs
            username = entry.get('username', '')
            if username:
                unique_users.add(username)
            
            source_ip = entry.get('source_ip', '')
            if source_ip:
                unique_ips.add(source_ip)
            
            # Login attempts
            if entry.get('is_failed_login', False):
                failed_logins += 1
            if entry.get('is_successful_login', False):
                successful_logins += 1
            if entry.get('is_rdp_login', False):
                rdp_attempts += 1
        
        # Format event IDs with descriptions
        event_id_details = {
            f"{eid} ({self.EVENT_DESCRIPTIONS.get(eid, 'Unknown')})": count
            for eid, count in event_ids.items()
        }
        
        # Format logon types with descriptions
        logon_type_details = {
            f"{lt} ({self.LOGON_TYPES.get(lt, 'Unknown')})": count
            for lt, count in logon_types.items()
        }
        
        base_stats.update({
            'unique_users': len(unique_users),
            'unique_source_ips': len(unique_ips),
            'failed_logins': failed_logins,
            'successful_logins': successful_logins,
            'rdp_attempts': rdp_attempts,
            'event_ids': event_id_details,
            'logon_types': logon_type_details,
        })
        
        return base_stats


if __name__ == "__main__":
    # Test the parser
    import sys
    
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
    else:
        log_file = "data/sample_logs/windows_security.csv"
    
    parser = WindowsEventParser(log_file)
    entries = parser.parse()
    
    print(f"\n{'='*60}")
    print(f"Windows Event Log Parser - Statistics")
    print(f"{'='*60}")
    
    stats = parser.get_statistics()
    print(f"\nTotal Entries: {stats['total_entries']}")
    print(f"Unique Users: {stats.get('unique_users', 0)}")
    print(f"Unique Source IPs: {stats.get('unique_source_ips', 0)}")
    print(f"Failed Logins: {stats.get('failed_logins', 0)}")
    print(f"Successful Logins: {stats.get('successful_logins', 0)}")
    print(f"RDP Attempts: {stats.get('rdp_attempts', 0)}")
    
    print(f"\nEvent IDs:")
    for event, count in stats.get('event_ids', {}).items():
        print(f"  {event}: {count}")
    
    print(f"\nLogon Types:")
    for logon_type, count in stats.get('logon_types', {}).items():
        print(f"  {logon_type}: {count}")
    
    print(f"\nSample Entries (first 3):")
    for i, entry in enumerate(entries[:3], 1):
        print(f"\n  Entry {i}:")
        print(f"    Event: {entry.get('event_description')}")
        print(f"    User: {entry.get('username')}")
        print(f"    Source IP: {entry.get('source_ip')}")
        print(f"    Logon Type: {entry.get('logon_type_description')}")
    
    print(f"\n{'='*60}\n")
