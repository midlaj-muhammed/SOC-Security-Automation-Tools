# API Integration Guide

## Threat Intelligence Providers

This project integrates with the following TI providers. Get your API keys from their respective developer portals.

### 1. VirusTotal
- **URL**: https://www.virustotal.com/
- **API Version**: v3
- **Required Scope**: Public API (Standard w/ rate limits) or Premium
- **Key Config**: `VIRUSTOTAL_API_KEY` in `.env` or `config/api_keys.json`

### 2. AbuseIPDB
- **URL**: https://www.abuseipdb.com/
- **API Version**: v2
- **Required Scope**: Check Endpoint
- **Key Config**: `ABUSEIPDB_API_KEY`

### 3. IPInfo
- **URL**: https://ipinfo.io/
- **API Version**: Standard
- **Required Scope**: Geolocation, ASN, Company
- **Key Config**: `IPINFO_API_KEY`

## Developing New Integrations

To add a new TI provider:

1. Create a method in `src/enrichment/ti_client.py`:
   ```python
   def _query_newprovider(self, ip: str) -> Dict[str, Any]:
       # ... implementation ...
   ```

2. Add provider config in `config/api_keys.json` template.

3. Update `get_ip_reputation` to call the new method and merge results.

## Rate Limiting

The `TIClient` handles rate limiting via simple try/except blocks. For heavy usage, consider implementing a token bucket or Leaky bucket algorithm in `src/enrichment/ti_client.py`.

## Caching

All API responses are cached in SQLite (`data/ti_cache.db`).
- **Default TTL**: 24 hours
- **Schema**:
  - `key`: IP address or hash
  - `provider`: Provider name
  - `data`: JSON response
  - `timestamp`: Fetch time

To clear cache manually:
```python
from src.enrichment.cache_manager import CacheManager
CacheManager().clear_expired()
```
