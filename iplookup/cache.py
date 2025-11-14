"""
Caching mechanisms for IP lookup results
"""

import time
import sqlite3
import threading
from typing import Optional, Dict, Any
from .exceptions import DatabaseError


class CacheInterface:
    """Interface for cache implementations"""

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    def set(self, key: str, value: Dict[str, Any], ttl: int = 86400) -> None:
        raise NotImplementedError

    def clear(self) -> None:
        raise NotImplementedError


class MemoryCache(CacheInterface):
    """In-memory cache with TTL support"""

    def __init__(self, max_size: int = 10000):
        self.max_size = max_size
        self.cache = {}
        self.expiry_times = {}
        self.access_times = {}
        self.lock = threading.RLock()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            if key not in self.cache:
                return None

            # Check if expired
            if key in self.expiry_times and time.time() > self.expiry_times[key]:
                del self.cache[key]
                if key in self.expiry_times:
                    del self.expiry_times[key]
                if key in self.access_times:
                    del self.access_times[key]
                return None

            # Update access time for LRU
            self.access_times[key] = time.time()
            return self.cache[key].copy()

    def set(self, key: str, value: Dict[str, Any], ttl: int = 86400) -> None:
        with self.lock:
            # Remove oldest items if cache is full
            if len(self.cache) >= self.max_size and key not in self.cache:
                self._remove_oldest()

            self.cache[key] = value.copy()
            self.expiry_times[key] = time.time() + ttl
            self.access_times[key] = time.time()

    def clear(self) -> None:
        with self.lock:
            self.cache.clear()
            self.expiry_times.clear()
            self.access_times.clear()

    def _remove_oldest(self) -> None:
        """Remove the least recently used item"""
        if not self.access_times:
            return

        oldest_key = min(self.access_times, key=self.access_times.get)
        del self.cache[oldest_key]
        if oldest_key in self.expiry_times:
            del self.expiry_times[oldest_key]
        del self.access_times[oldest_key]


class SQLiteCache(CacheInterface):
    """SQLite-based persistent cache"""

    def __init__(self, db_path: str = "ip_cache.db"):
        self.db_path = db_path
        self.lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        """Initialize the cache database"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS ip_cache (
                        key TEXT PRIMARY KEY,
                        value TEXT,
                        expiry_time REAL,
                        created_time REAL
                    )
                ''')
                cursor.execute('''
                    CREATE INDEX IF NOT EXISTS idx_expiry ON ip_cache(expiry_time)
                ''')
                conn.commit()
        except sqlite3.Error as e:
            raise DatabaseError(f"Failed to initialize cache database: {e}")

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            try:
                with sqlite3.connect(self.db_path) as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        SELECT value, expiry_time FROM ip_cache
                        WHERE key = ?
                    ''', (key,))
                    result = cursor.fetchone()

                    if not result:
                        return None

                    value_json, expiry_time = result

                    # Check if expired
                    if expiry_time and time.time() > expiry_time:
                        # Remove expired entry
                        cursor.execute('DELETE FROM ip_cache WHERE key = ?', (key,))
                        conn.commit()
                        return None

                    import json
                    return json.loads(value_json)

            except (sqlite3.Error, json.JSONDecodeError) as e:
                # Remove corrupted entry
                try:
                    with sqlite3.connect(self.db_path) as conn:
                        cursor = conn.cursor()
                        cursor.execute('DELETE FROM ip_cache WHERE key = ?', (key,))
                        conn.commit()
                except sqlite3.Error:
                    pass
                return None

    def set(self, key: str, value: Dict[str, Any], ttl: int = 86400) -> None:
        with self.lock:
            try:
                with sqlite3.connect(self.db_path) as conn:
                    cursor = conn.cursor()
                    import json

                    expiry_time = time.time() + ttl
                    value_json = json.dumps(value)

                    cursor.execute('''
                        INSERT OR REPLACE INTO ip_cache (key, value, expiry_time, created_time)
                        VALUES (?, ?, ?, ?)
                    ''', (key, value_json, expiry_time, time.time()))
                    conn.commit()

            except sqlite3.Error as e:
                raise DatabaseError(f"Failed to cache data: {e}")

    def clear(self) -> None:
        with self.lock:
            try:
                with sqlite3.connect(self.db_path) as conn:
                    cursor = conn.cursor()
                    cursor.execute('DELETE FROM ip_cache')
                    conn.commit()
            except sqlite3.Error as e:
                raise DatabaseError(f"Failed to clear cache: {e}")

    def cleanup_expired(self) -> int:
        """Remove expired entries and return count of removed items"""
        with self.lock:
            try:
                with sqlite3.connect(self.db_path) as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        DELETE FROM ip_cache
                        WHERE expiry_time IS NOT NULL AND expiry_time < ?
                    ''', (time.time(),))
                    conn.commit()
                    return cursor.rowcount
            except sqlite3.Error as e:
                raise DatabaseError(f"Failed to cleanup expired cache: {e}")

    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics"""
        with self.lock:
            try:
                with sqlite3.connect(self.db_path) as conn:
                    cursor = conn.cursor()

                    # Total entries
                    cursor.execute('SELECT COUNT(*) FROM ip_cache')
                    total = cursor.fetchone()[0]

                    # Expired entries
                    cursor.execute('''
                        SELECT COUNT(*) FROM ip_cache
                        WHERE expiry_time IS NOT NULL AND expiry_time < ?
                    ''', (time.time(),))
                    expired = cursor.fetchone()[0]

                    # Database size
                    cursor.execute("SELECT page_count * page_size as size FROM pragma_page_count(), pragma_page_size()")
                    size_bytes = cursor.fetchone()[0] if cursor.fetchone() else 0

                    return {
                        'total_entries': total,
                        'expired_entries': expired,
                        'valid_entries': total - expired,
                        'size_bytes': size_bytes
                    }
            except sqlite3.Error:
                return {
                    'total_entries': 0,
                    'expired_entries': 0,
                    'valid_entries': 0,
                    'size_bytes': 0
                }