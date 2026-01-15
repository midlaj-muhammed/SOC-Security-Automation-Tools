"""
Threat Intelligence Integration

Unified client for querying multiple TI APIs:
- VirusTotal
- AbuseIPDB
- IPInfo
"""

import requests
import json
import os
from typing import Dict, Any, Optional
from dotenv import load_dotenv

from ..utils.logger import get_logger
from .cache_manager import CacheManager


class TIClient:
    """Unified client for Threat Intelligence APIs."""
    
    def __init__(self, cache_enabled: bool = True):
        """Initialize TI client."""
        load_dotenv()
        self.logger = get_logger("enrichment.ti_client")
        
        self.api_keys = {
            'virustotal': os.getenv('VIRUSTOTAL_API_KEY'),
            'abuseipdb': os.getenv('ABUSEIPDB_API_KEY'),
            'ipinfo': os.getenv('IPINFO_API_KEY')
        }
        
        self.cache = CacheManager() if cache_enabled else None
        
        # Log missing keys
        missing = [k for k, v in self.api_keys.items() if not v or "YOUR_" in v]
        if missing:
            self.logger.warning(
                f"Missing API keys for: {', '.join(missing)}. "
                "Using mock data for these providers."
            )
    
    def get_ip_reputation(self, ip: str) -> Dict[str, Any]:
        """
        Get aggregated reputation for an IP.
        
        Args:
            ip: IP address
            
        Returns:
            Dictionary with reputation data from all available providers
        """
        if self._is_private_ip(ip):
            return {'is_private': True, 'reputation': 'neutral'}
            
        results = {
            'abuseipdb': self._query_abuseipdb(ip),
            'virustotal': self._query_virustotal(ip),
            'ipinfo': self._query_ipinfo(ip),
            'timestamp': str(os.path.getmtime(__file__)) # Placeholder timestamp
        }
        
        # Calculate aggregate score (simple logic)
        score = 0
        if results['abuseipdb'].get('abuseConfidenceScore', 0) > 50:
            score += 50
        if results['virustotal'].get('malicious', 0) > 0:
            score += 50
            
        results['aggregate_score'] = min(score, 100)
        results['verdict'] = 'malicious' if score >= 50 else 'clean'
        
        return results
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private."""
        from ipaddress import ip_address
        try:
            return ip_address(ip).is_private
        except ValueError:
            return False
            
    def _query_abuseipdb(self, ip: str) -> Dict[str, Any]:
        """Query AbuseIPDB."""
        provider = 'abuseipdb'
        
        # Check cache
        if self.cache:
            cached = self.cache.get(ip, provider)
            if cached:
                return cached
        
        api_key = self.api_keys.get(provider)
        if not api_key or "YOUR_" in api_key:
            return self._mock_abuseipdb(ip)
            
        try:
            url = 'https://api.abuseipdb.com/api/v2/check'
            querystring = {'ipAddress': ip, 'maxAgeInDays': '90'}
            headers = {'Key': api_key, 'Accept': 'application/json'}
            
            response = requests.get(url, headers=headers, params=querystring, timeout=5)
            response.raise_for_status()
            
            data = response.json().get('data', {})
            
            # Cache success
            if self.cache:
                self.cache.set(ip, provider, data)
                
            return data
            
        except Exception as e:
            self.logger.error(f"AbuseIPDB query failed for {ip}: {e}")
            return {'error': str(e)}
            
    def _query_virustotal(self, ip: str) -> Dict[str, Any]:
        """Query VirusTotal."""
        provider = 'virustotal'
        
        if self.cache:
            cached = self.cache.get(ip, provider)
            if cached:
                return cached
                
        api_key = self.api_keys.get(provider)
        if not api_key or "YOUR_" in api_key:
            return self._mock_virustotal(ip)
            
        try:
            url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip}'
            headers = {'x-apikey': api_key}
            
            response = requests.get(url, headers=headers, timeout=5)
            response.raise_for_status()
            
            data = response.json().get('data', {}).get('attributes', {})
            stats = data.get('last_analysis_stats', {})
            
            result = {
                'malicious': stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0),
                'harmless': stats.get('harmless', 0),
                'country': data.get('country'),
                'owner': data.get('as_owner')
            }
            
            if self.cache:
                self.cache.set(ip, provider, result)
                
            return result
            
        except Exception as e:
            self.logger.error(f"VirusTotal query failed for {ip}: {e}")
            return {'error': str(e)}

    def _query_ipinfo(self, ip: str) -> Dict[str, Any]:
        """Query IPInfo."""
        provider = 'ipinfo'
        
        if self.cache:
            cached = self.cache.get(ip, provider)
            if cached:
                return cached
                
        api_key = self.api_keys.get(provider)
        if not api_key or "YOUR_" in api_key:
            return self._mock_ipinfo(ip)
            
        try:
            url = f'https://ipinfo.io/{ip}'
            params = {'token': api_key}
            
            response = requests.get(url, params=params, timeout=5)
            response.raise_for_status()
            
            data = response.json()
            
            if self.cache:
                self.cache.set(ip, provider, data)
                
            return data
            
        except Exception as e:
            self.logger.error(f"IPInfo query failed for {ip}: {e}")
            return {'error': str(e)}

    # Mock Methods for Testing/Fallback
    def _mock_abuseipdb(self, ip: str) -> Dict[str, Any]:
        """Return mock AbuseIPDB data."""
        # Deterministic mock based on IP last octet
        last_octet = int(ip.split('.')[-1]) if '.' in ip else 0
        is_bad = last_octet % 2 == 0  # Even IPs are bad in mock
        
        return {
            'ipAddress': ip,
            'isPublic': True,
            'ipVersion': 4,
            'isWhitelisted': False,
            'abuseConfidenceScore': 85 if is_bad else 0,
            'countryCode': 'US',
            'isp': 'Mock ISP',
            'totalReports': 50 if is_bad else 0
        }

    def _mock_virustotal(self, ip: str) -> Dict[str, Any]:
        """Return mock VirusTotal data."""
        last_octet = int(ip.split('.')[-1]) if '.' in ip else 0
        is_bad = last_octet % 2 == 0
        
        return {
            'malicious': 5 if is_bad else 0,
            'suspicious': 2 if is_bad else 0,
            'harmless': 70,
            'country': 'US',
            'owner': 'Mock owner'
        }

    def _mock_ipinfo(self, ip: str) -> Dict[str, Any]:
        """Return mock IPInfo data."""
        return {
            'ip': ip,
            'city': 'Mountain View',
            'region': 'California',
            'country': 'US',
            'loc': '37.3860,-122.0838',
            'org': 'AS15169 Google LLC',
            'timezone': 'America/Los_Angeles'
        }


if __name__ == "__main__":
    client = TIClient()
    
    test_ip = "8.8.8.8"
    print(f"Checking reputation for {test_ip}...")
    
    rep = client.get_ip_reputation(test_ip)
    print(json.dumps(rep, indent=2))
    
    if rep['verdict'] == 'malicious':
         print("❌ Bad IP")
    else:
         print("✅ Good IP")
