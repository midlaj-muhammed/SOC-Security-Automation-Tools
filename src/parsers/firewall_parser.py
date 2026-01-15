"""
Firewall Log Parser

Parses firewall logs in syslog format.
Extracts source/destination IPs, ports, protocols, and actions.
"""

import re
from typing import Dict, Optional, Any
from datetime import datetime

from .base_parser import BaseParser
from ..utils.validators import is_valid_ip, is_valid_port


class FirewallParser(BaseParser):
    """Parser for firewall logs in syslog format."""
    
    # Firewall log pattern
    # Example: Jan 15 10:30:45 firewall kernel: [FIREWALL] DENY SRC=203.0.113.42 DST=192.168.1.100 PROTO=TCP SPT=54321 DPT=22
    LOG_PATTERN = re.compile(
        r'(?P<timestamp>\w+ \d+ \d+:\d+:\d+) \w+ \w+: \[FIREWALL\] '
        r'(?P<action>\w+) '
        r'SRC=(?P<src_ip>[\d\.]+) '
        r'DST=(?P<dst_ip>[\d\.]+) '
        r'PROTO=(?P<protocol>\w+) '
        r'SPT=(?P<src_port>\d+) '
        r'DPT=(?P<dst_port>\d+)'
    )
    
    def __init__(self, log_file: str):
        """
        Initialize firewall parser.
        
        Args:
            log_file: Path to firewall log file
        """
        super().__init__(log_file, parser_name="FirewallParser")
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse a single firewall log line.
        
        Args:
            line: Raw log line
            
        Returns:
            Parsed log entry or None if parsing fails
        """
        match = self.LOG_PATTERN.match(line)
        if not match:
            return None
        
        data = match.groupdict()
        
        # Validate IPs
        src_ip = data.get('src_ip', '')
        dst_ip = data.get('dst_ip', '')
        
        if not is_valid_ip(src_ip) or not is_valid_ip(dst_ip):
            self.logger.warning(f"Invalid IP address: {src_ip} or {dst_ip}")
            return None
        
        # Validate ports
        try:
            src_port = int(data.get('src_port', 0))
            dst_port = int(data.get('dst_port', 0))
            
            if not is_valid_port(src_port) or not is_valid_port(dst_port):
                self.logger.warning(f"Invalid port: {src_port} or {dst_port}")
                return None
        except ValueError:
            return None
        
        # Parse timestamp (syslog format: Jan 15 10:30:45)
        try:
            timestamp_str = data.get('timestamp', '')
            # Add current year since syslog doesn't include it
            current_year = datetime.now().year
            timestamp = datetime.strptime(
                f"{current_year} {timestamp_str}",
                "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            self.logger.warning(f"Invalid timestamp: {timestamp_str}")
            timestamp = None
        
        action = data.get('action', '').upper()
        protocol = data.get('protocol', '').upper()
        
        return {
            'event_type': 'connection',
            'timestamp': timestamp.isoformat() if timestamp else None,
            'source_ip': src_ip,
            'destination_ip': dst_ip,
            'source_port': src_port,
            'destination_port': dst_port,
            'protocol': protocol,
            'action': action,
            'is_blocked': action == 'DENY',
            'is_allowed': action == 'ALLOW',
            'is_tcp': protocol == 'TCP',
            'is_udp': protocol == 'UDP',
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get detailed statistics about parsed firewall logs.
        
        Returns:
            Dictionary with statistics
        """
        base_stats = super().get_statistics()
        
        if not self.parsed_entries:
            return base_stats
        
        # Statistics
        actions = {}
        protocols = {}
        unique_src_ips = set()
        unique_dst_ips = set()
        blocked_count = 0
        port_access = {}
        
        for entry in self.parsed_entries:
            # Actions
            action = entry.get('action', '')
            actions[action] = actions.get(action, 0) + 1
            
            # Protocols
            protocol = entry.get('protocol', '')
            protocols[protocol] = protocols.get(protocol, 0) + 1
            
            # IPs
            unique_src_ips.add(entry.get('source_ip', ''))
            unique_dst_ips.add(entry.get('destination_ip', ''))
            
            # Blocked
            if entry.get('is_blocked', False):
                blocked_count += 1
            
            # Port access
            dst_port = entry.get('destination_port', 0)
            port_access[dst_port] = port_access.get(dst_port, 0) + 1
        
        # Top 10 accessed ports
        top_ports = dict(sorted(
            port_access.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10])
        
        base_stats.update({
            'unique_source_ips': len(unique_src_ips),
            'unique_destination_ips': len(unique_dst_ips),
            'blocked_count': blocked_count,
            'block_rate': blocked_count / len(self.parsed_entries) if self.parsed_entries else 0,
            'actions': actions,
            'protocols': protocols,
            'top_ports': top_ports,
        })
        
        return base_stats


if __name__ == "__main__":
    # Test the parser
    import sys
    
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
    else:
        log_file = "data/sample_logs/firewall.log"
    
    parser = FirewallParser(log_file)
    entries = parser.parse()
    
    print(f"\n{'='*60}")
    print(f"Firewall Log Parser - Statistics")
    print(f"{'='*60}")
    
    stats = parser.get_statistics()
    print(f"\nTotal Entries: {stats['total_entries']}")
    print(f"Unique Source IPs: {stats.get('unique_source_ips', 0)}")
    print(f"Unique Destination IPs: {stats.get('unique_destination_ips', 0)}")
    print(f"Blocked Count: {stats.get('blocked_count', 0)}")
    print(f"Block Rate: {stats.get('block_rate', 0):.2%}")
    
    print(f"\nActions:")
    for action, count in stats.get('actions', {}).items():
        print(f"  {action}: {count}")
    
    print(f"\nProtocols:")
    for protocol, count in stats.get('protocols', {}).items():
        print(f"  {protocol}: {count}")
    
    print(f"\nTop 10 Accessed Ports:")
    for port, count in stats.get('top_ports', {}).items():
        print(f"  Port {port}: {count} connections")
    
    print(f"\nSample Entries (first 3):")
    for i, entry in enumerate(entries[:3], 1):
        print(f"\n  Entry {i}:")
        print(f"    {entry.get('source_ip')}:{entry.get('source_port')} -> "
              f"{entry.get('destination_ip')}:{entry.get('destination_port')}")
        print(f"    Protocol: {entry.get('protocol')}")
        print(f"    Action: {entry.get('action')}")
    
    print(f"\n{'='*60}\n")
