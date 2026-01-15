"""
Nginx/Apache Log Parser

Parses Nginx and Apache access logs in combined format.
Extracts IP, timestamp, HTTP method, URL, status code, bytes, user agent.
"""

import re
from typing import Dict, Optional, Any
from datetime import datetime

from .base_parser import BaseParser
from ..utils.validators import is_valid_ip


class NginxParser(BaseParser):
    """Parser for Nginx/Apache access logs in combined format."""
    
    # Nginx combined log format regex
    LOG_PATTERN = re.compile(
        r'(?P<ip>[\d\.]+) - - \[(?P<timestamp>[^\]]+)\] '
        r'"(?P<method>\w+) (?P<url>[^\s]+) HTTP/[\d\.]+" '
        r'(?P<status>\d+) (?P<bytes>\d+) '
        r'"(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)"'
    )
    
    def __init__(self, log_file: str):
        """
        Initialize Nginx parser.
        
        Args:
            log_file: Path to Nginx/Apache access log
        """
        super().__init__(log_file, parser_name="NginxParser")
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse a single Nginx log line.
        
        Args:
            line: Raw log line
            
        Returns:
            Parsed log entry or None if parsing fails
        """
        match = self.LOG_PATTERN.match(line)
        if not match:
            return None
        
        data = match.groupdict()
        
        # Validate IP
        ip = data.get('ip', '')
        if not is_valid_ip(ip):
            self.logger.warning(f"Invalid IP address: {ip}")
            return None
        
        # Parse timestamp
        try:
            timestamp_str = data.get('timestamp', '')
            # Format: 15/Jan/2026:10:30:45 +0000
            timestamp = datetime.strptime(
                timestamp_str, 
                "%d/%b/%Y:%H:%M:%S %z"
            )
        except ValueError:
            self.logger.warning(f"Invalid timestamp: {timestamp_str}")
            timestamp = None
        
        # Convert status and bytes to integers
        try:
            status_code = int(data.get('status', 0))
            bytes_sent = int(data.get('bytes', 0))
        except ValueError:
            status_code = 0
            bytes_sent = 0
        
        return {
            'event_type': 'http_request',
            'source_ip': ip,
            'timestamp': timestamp.isoformat() if timestamp else None,
            'http_method': data.get('method', ''),
            'url': data.get('url', ''),
            'status_code': status_code,
            'bytes_sent': bytes_sent,
            'referrer': data.get('referrer', ''),
            'user_agent': data.get('user_agent', ''),
            'is_error': status_code >= 400,
            'is_server_error': status_code >= 500,
            'is_client_error': 400 <= status_code < 500,
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get detailed statistics about parsed Nginx logs.
        
        Returns:
            Dictionary with statistics
        """
        base_stats = super().get_statistics()
        
        if not self.parsed_entries:
            return base_stats
        
        # Count by status code
        status_codes = {}
        methods = {}
        unique_ips = set()
        total_bytes = 0
        error_count = 0
        
        for entry in self.parsed_entries:
            # Status codes
            status = entry.get('status_code', 0)
            status_codes[status] = status_codes.get(status, 0) + 1
            
            # HTTP methods
            method = entry.get('http_method', '')
            methods[method] = methods.get(method, 0) + 1
            
            # Unique IPs
            unique_ips.add(entry.get('source_ip', ''))
            
            # Bytes
            total_bytes += entry.get('bytes_sent', 0)
            
            # Errors
            if entry.get('is_error', False):
                error_count += 1
        
        base_stats.update({
            'unique_ips': len(unique_ips),
            'total_bytes': total_bytes,
            'error_count': error_count,
            'error_rate': error_count / len(self.parsed_entries) if self.parsed_entries else 0,
            'status_codes': status_codes,
            'http_methods': methods,
        })
        
        return base_stats


if __name__ == "__main__":
    # Test the parser
    import sys
    
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
    else:
        log_file = "data/sample_logs/nginx_access.log"
    
    parser = NginxParser(log_file)
    entries = parser.parse()
    
    print(f"\n{'='*60}")
    print(f"Nginx Log Parser - Statistics")
    print(f"{'='*60}")
    
    stats = parser.get_statistics()
    print(f"\nTotal Entries: {stats['total_entries']}")
    print(f"Unique IPs: {stats.get('unique_ips', 0)}")
    print(f"Total Bytes: {stats.get('total_bytes', 0):,}")
    print(f"Error Count: {stats.get('error_count', 0)}")
    print(f"Error Rate: {stats.get('error_rate', 0):.2%}")
    
    print(f"\nHTTP Methods:")
    for method, count in stats.get('http_methods', {}).items():
        print(f"  {method}: {count}")
    
    print(f"\nStatus Codes:")
    for status, count in sorted(stats.get('status_codes', {}).items()):
        print(f"  {status}: {count}")
    
    print(f"\nSample Entries (first 3):")
    for i, entry in enumerate(entries[:3], 1):
        print(f"\n  Entry {i}:")
        print(f"    IP: {entry.get('source_ip')}")
        print(f"    Method: {entry.get('http_method')} {entry.get('url')}")
        print(f"    Status: {entry.get('status_code')}")
        print(f"    User Agent: {entry.get('user_agent')[:50]}...")
    
    print(f"\n{'='*60}\n")
