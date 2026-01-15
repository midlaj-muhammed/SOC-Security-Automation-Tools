#!/usr/bin/env python3
"""
Sample Log Generator for SOC Security Automation Testing

Generates realistic log files including:
- Nginx/Apache access logs
- Firewall syslog entries
- Windows Security Event Logs (CSV format)

Includes both normal traffic and simulated attack patterns.
"""

import random
import datetime
from pathlib import Path
from typing import List, Tuple


class LogGenerator:
    """Generate realistic sample logs for testing."""
    
    def __init__(self, output_dir: str = "data/sample_logs"):
        """Initialize log generator."""
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Sample data
        self.legitimate_ips = [
            "192.168.1.10", "192.168.1.15", "192.168.1.20",
            "10.0.0.5", "10.0.0.12", "172.16.0.8"
        ]
        
        self.suspicious_ips = [
            "203.0.113.42",  # Simulated attacker
            "198.51.100.88",  # Port scanner
            "185.220.101.5",  # Brute force
        ]
        
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
            "curl/7.68.0",
            "python-requests/2.25.1",
        ]
        
        self.malicious_user_agents = [
            "sqlmap/1.5.2",
            "nikto/2.1.6",
            "nmap scripting engine",
            "masscan/1.0.5",
        ]
        
        self.urls = [
            "/", "/index.html", "/about.html", "/contact.html",
            "/api/users", "/api/products", "/dashboard",
            "/login", "/logout", "/admin",
        ]
        
        self.attack_urls = [
            "/admin' OR '1'='1",
            "/login?user=admin&pass=' OR '1'='1--",
            "/api/users?id=1 UNION SELECT * FROM passwords",
            "/../../../etc/passwd",
        ]
        
        self.windows_usernames = [
            "Administrator", "jsmith", "mdoe", "sysadmin",
            "backup_user", "web_service"
        ]
    
    def generate_nginx_logs(self, num_entries: int = 1000, attack_ratio: float = 0.1):
        """
        Generate Nginx access logs.
        
        Args:
            num_entries: Number of log entries to generate
            attack_ratio: Ratio of malicious entries (0.0 to 1.0)
        """
        output_file = self.output_dir / "nginx_access.log"
        
        with open(output_file, 'w') as f:
            base_time = datetime.datetime.now() - datetime.timedelta(hours=24)
            
            for i in range(num_entries):
                # Decide if this is an attack entry
                is_attack = random.random() < attack_ratio
                
                # Generate timestamp
                timestamp = base_time + datetime.timedelta(seconds=i * 86400 / num_entries)
                time_str = timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
                
                # Select IP
                if is_attack:
                    ip = random.choice(self.suspicious_ips)
                    user_agent = random.choice(self.malicious_user_agents)
                    url = random.choice(self.attack_urls)
                    status = random.choice([401, 403, 404, 500])
                else:
                    ip = random.choice(self.legitimate_ips)
                    user_agent = random.choice(self.user_agents)
                    url = random.choice(self.urls)
                    status = random.choice([200, 200, 200, 304, 404])
                
                method = random.choice(["GET", "POST", "PUT", "DELETE"])
                bytes_sent = random.randint(200, 50000)
                
                # Nginx combined log format
                log_line = (
                    f'{ip} - - [{time_str}] "{method} {url} HTTP/1.1" '
                    f'{status} {bytes_sent} "-" "{user_agent}"\n'
                )
                f.write(log_line)
        
        print(f"✓ Generated {num_entries} Nginx log entries: {output_file}")
    
    def generate_firewall_logs(self, num_entries: int = 500, attack_ratio: float = 0.15):
        """
        Generate firewall syslog entries.
        
        Args:
            num_entries: Number of log entries
            attack_ratio: Ratio of suspicious entries
        """
        output_file = self.output_dir / "firewall.log"
        
        with open(output_file, 'w') as f:
            base_time = datetime.datetime.now() - datetime.timedelta(hours=24)
            
            for i in range(num_entries):
                is_attack = random.random() < attack_ratio
                
                timestamp = base_time + datetime.timedelta(seconds=i * 86400 / num_entries)
                time_str = timestamp.strftime("%b %d %H:%M:%S")
                
                if is_attack:
                    src_ip = random.choice(self.suspicious_ips)
                    dst_port = random.randint(1, 1024)  # Port scan
                    action = "DENY"
                else:
                    src_ip = random.choice(self.legitimate_ips)
                    dst_port = random.choice([80, 443, 22, 3389, 53])
                    action = "ALLOW"
                
                dst_ip = random.choice(["192.168.1.100", "192.168.1.101"])
                src_port = random.randint(1024, 65535)
                protocol = random.choice(["TCP", "UDP"])
                
                # Syslog format
                log_line = (
                    f'{time_str} firewall kernel: [FIREWALL] {action} '
                    f'SRC={src_ip} DST={dst_ip} PROTO={protocol} '
                    f'SPT={src_port} DPT={dst_port}\n'
                )
                f.write(log_line)
        
        print(f"✓ Generated {num_entries} firewall log entries: {output_file}")
    
    def generate_windows_event_logs(self, num_entries: int = 300, attack_ratio: float = 0.2):
        """
        Generate Windows Security Event Logs (CSV format).
        
        Args:
            num_entries: Number of log entries
            attack_ratio: Ratio of failed login attempts
        """
        output_file = self.output_dir / "windows_security.csv"
        
        with open(output_file, 'w') as f:
            # CSV header
            f.write("Timestamp,EventID,Level,Source,Message,Username,SourceIP,LogonType\n")
            
            base_time = datetime.datetime.now() - datetime.timedelta(hours=24)
            
            for i in range(num_entries):
                is_attack = random.random() < attack_ratio
                
                timestamp = base_time + datetime.timedelta(seconds=i * 86400 / num_entries)
                time_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
                
                if is_attack:
                    # Failed login (Event ID 4625)
                    event_id = 4625
                    level = "Warning"
                    source_ip = random.choice(self.suspicious_ips)
                    username = random.choice(self.windows_usernames)
                    message = f"An account failed to log on. Account: {username}"
                    logon_type = 10  # RDP
                else:
                    # Successful login (Event ID 4624) or other events
                    event_id = random.choice([4624, 4672, 4648])
                    level = "Information"
                    source_ip = random.choice(self.legitimate_ips)
                    username = random.choice(self.windows_usernames)
                    
                    if event_id == 4624:
                        message = f"An account was successfully logged on. Account: {username}"
                        logon_type = random.choice([2, 3, 10])
                    elif event_id == 4672:
                        message = f"Special privileges assigned to new logon. Account: {username}"
                        logon_type = 2
                    else:
                        message = f"A logon was attempted using explicit credentials. Account: {username}"
                        logon_type = 2
                
                source = "Microsoft-Windows-Security-Auditing"
                
                log_line = (
                    f'{time_str},{event_id},{level},{source},'
                    f'"{message}",{username},{source_ip},{logon_type}\n'
                )
                f.write(log_line)
        
        print(f"✓ Generated {num_entries} Windows event log entries: {output_file}")
    
    def generate_all(self):
        """Generate all sample log types."""
        print("\n🔧 Generating sample log files...\n")
        self.generate_nginx_logs(num_entries=1000, attack_ratio=0.1)
        self.generate_firewall_logs(num_entries=500, attack_ratio=0.15)
        self.generate_windows_event_logs(num_entries=300, attack_ratio=0.2)
        print("\n✅ All sample logs generated successfully!\n")


if __name__ == "__main__":
    generator = LogGenerator()
    generator.generate_all()
