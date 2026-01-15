"""
Cache Manager for Threat Intelligence

Provides local caching for API responses to minimize quota usage.
Uses SQLite for persistent storage.
"""

import sqlite3
import json
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, Tuple
from pathlib import Path

from ..utils.logger import get_logger


class CacheManager:
    """Manages local cache for Threat Intelligence data."""
    
    def __init__(self, db_path: str = "data/ti_cache.db", ttl_hours: int = 24):
        """
        Initialize cache manager.
        
        Args:
            db_path: Path to SQLite database
            ttl_hours: Time-to-live for cache entries in hours
        """
        self.db_path = Path(db_path)
        self.ttl = timedelta(hours=ttl_hours)
        self.logger = get_logger("enrichment.cache")
        
        # Ensure directory exists
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        self._init_db()
    
    def _init_db(self):
        """Initialize database schema."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ti_cache (
                        key TEXT PRIMARY KEY,
                        provider TEXT,
                        data TEXT,
                        timestamp DATETIME
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_timestamp 
                    ON ti_cache(timestamp)
                """)
        except Exception as e:
            self.logger.error(f"Failed to initialize cache DB: {e}")
    
    def get(self, key: str, provider: str) -> Optional[Dict[str, Any]]:
        """
        Get data from cache.
        
        Args:
            key: Lookup key (IP, domain, hash)
            provider: TI provider name
            
        Returns:
            Cached data dict or None if not found/expired
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute(
                    "SELECT data, timestamp FROM ti_cache WHERE key = ? AND provider = ?",
                    (key, provider)
                )
                row = cursor.fetchone()
                
                if row:
                    data_json, timestamp_str = row
                    timestamp = datetime.fromisoformat(timestamp_str)
                    
                    # Check expiration
                    if datetime.now() - timestamp < self.ttl:
                        return json.loads(data_json)
                    else:
                        # Expired
                        self.logger.debug(f"Cache expired for {key} ({provider})")
                        
        except Exception as e:
            self.logger.error(f"Cache lookup failed: {e}")
            
        return None
    
    def set(self, key: str, provider: str, data: Dict[str, Any]):
        """
        Save data to cache.
        
        Args:
            key: Lookup key
            provider: TI provider name
            data: Data to cache
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO ti_cache (key, provider, data, timestamp)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        key,
                        provider,
                        json.dumps(data),
                        datetime.now().isoformat()
                    )
                )
        except Exception as e:
            self.logger.error(f"Failed to write to cache: {e}")
            
    def clear_expired(self):
        """Remove expired entries."""
        cutoff = (datetime.now() - self.ttl).isoformat()
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute(
                    "DELETE FROM ti_cache WHERE timestamp < ?",
                    (cutoff,)
                )
                if cursor.rowcount > 0:
                    self.logger.info(f"Cleaned {cursor.rowcount} expired entries")
        except Exception as e:
            self.logger.error(f"Failed to clear cache: {e}")


if __name__ == "__main__":
    # Test harness
    print("Testing CacheManager...")
    cache = CacheManager(db_path="data/test_cache.db")
    
    # Test set
    test_data = {"reputation": "malicious", "score": 90}
    cache.set("1.2.3.4", "virustotal", test_data)
    
    # Test get
    result = cache.get("1.2.3.4", "virustotal")
    print(f"Retrieved: {result}")
    
    if result == test_data:
        print("✅ Cache test passed")
    else:
        print("❌ Cache test failed")
