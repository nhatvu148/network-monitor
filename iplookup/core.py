"""
Core IPLookup class that orchestrates multiple sources and caching
"""

import time
import threading
from typing import List, Optional, Dict, Any, Union
from .sources import LookupSource, MaxMindSource, IPAPISource, IPAPICOSource
from .cache import CacheInterface, MemoryCache, SQLiteCache
from .exceptions import IPLookupError, SourceUnavailableError
from .utils import is_private_ip


class IPLookup:
    """
    Main IP lookup class that manages multiple sources and caching
    """

    def __init__(self,
                 cache: Optional[CacheInterface] = None,
                 sources: Optional[List[LookupSource]] = None,
                 max_retries: int = 3,
                 fallback_enabled: bool = True):
        """
        Initialize IP lookup

        Args:
            cache: Cache implementation (MemoryCache, SQLiteCache, or custom)
            sources: List of lookup sources (auto-created if None)
            max_retries: Maximum retry attempts per source
            fallback_enabled: Enable fallback to next source on failure
        """
        self.max_retries = max_retries
        self.fallback_enabled = fallback_enabled
        self.lock = threading.RLock()

        # Initialize cache
        self.cache = cache or SQLiteCache()

        # Initialize sources
        if sources is None:
            self.sources = self._create_default_sources()
        else:
            self.sources = sources

        # Statistics
        self.stats = {
            'lookups': 0,
            'cache_hits': 0,
            'source_calls': {source.name: 0 for source in self.sources},
            'errors': 0,
            'rate_limits': 0
        }

    def _create_default_sources(self) -> List[LookupSource]:
        """Create default list of lookup sources"""
        sources = []

        # Try to add MaxMind if database is available
        try:
            sources.append(MaxMindSource())
        except SourceUnavailableError:
            pass  # MaxMind not available, will use online sources only

        # Add free online sources
        sources.extend([
            IPAPISource(),  # ip-api.com - unlimited
            IPAPICOSource(),  # ipapi.co - limited but good
        ])

        return sources

    def add_source(self, source: LookupSource):
        """Add a new lookup source"""
        with self.lock:
            self.sources.append(source)
            self.stats['source_calls'][source.name] = 0

    def remove_source(self, source_name: str) -> bool:
        """Remove a lookup source by name"""
        with self.lock:
            for i, source in enumerate(self.sources):
                if source.name == source_name:
                    del self.sources[i]
                    if source_name in self.stats['source_calls']:
                        del self.stats['source_calls'][source_name]
                    return True
            return False

    def lookup(self, ip: str, use_cache: bool = True) -> Dict[str, Any]:
        """
        Lookup IP address information

        Args:
            ip: IP address to lookup
            use_cache: Whether to use cached results

        Returns:
            Dict containing at least: country, org, source
        """
        with self.lock:
            self.stats['lookups'] += 1

        # Handle private IPs immediately
        if is_private_ip(ip):
            return {
                'country': 'PR',
                'org': 'Private',
                'source': 'private',
                'timestamp': time.time()
            }

        # Try cache first
        if use_cache and self.cache:
            cached_result = self.cache.get(ip)
            if cached_result:
                with self.lock:
                    self.stats['cache_hits'] += 1
                return cached_result

        # Try each source until we get a result
        last_error = None

        for source in self.sources:
            if source.is_rate_limited():
                continue

            for attempt in range(self.max_retries):
                try:
                    with self.lock:
                        self.stats['source_calls'][source.name] += 1

                    result = source.lookup(ip)

                    if result:
                        # Add timestamp and cache the result
                        result['timestamp'] = time.time()
                        if use_cache and self.cache:
                            self.cache.set(ip, result)

                        return result

                except Exception as e:
                    last_error = e
                    with self.lock:
                        self.stats['errors'] += 1

                    # Don't retry rate limit errors
                    if "rate limit" in str(e).lower():
                        with self.lock:
                            self.stats['rate_limits'] += 1
                        break

                    # Wait before retry
                    if attempt < self.max_retries - 1:
                        time.sleep(0.5 * (attempt + 1))

            # If fallback is disabled, break after first source
            if not self.fallback_enabled:
                break

        # Fallback result if all sources fail
        fallback_result = {
            'country': '??',
            'org': 'Unknown',
            'source': 'fallback',
            'error': str(last_error) if last_error else 'All sources failed',
            'timestamp': time.time()
        }

        # Cache fallback result for a shorter time
        if use_cache and self.cache:
            self.cache.set(ip, fallback_result, ttl=300)  # 5 minutes

        return fallback_result

    def batch_lookup(self, ips: List[str], use_cache: bool = True) -> Dict[str, Dict[str, Any]]:
        """
        Lookup multiple IP addresses

        Args:
            ips: List of IP addresses
            use_cache: Whether to use cached results

        Returns:
            Dict mapping IP to lookup result
        """
        results = {}
        for ip in ips:
            results[ip] = self.lookup(ip, use_cache=use_cache)
        return results

    def preload_cache(self, ips: List[str]) -> Dict[str, bool]:
        """
        Preload cache with IP lookups

        Args:
            ips: List of IP addresses to preload

        Returns:
            Dict mapping IP to success status
        """
        results = {}
        for ip in ips:
            try:
                self.lookup(ip, use_cache=True)
                results[ip] = True
            except Exception:
                results[ip] = False
        return results

    def clear_cache(self):
        """Clear all cached results"""
        if self.cache:
            self.cache.clear()

    def get_stats(self) -> Dict[str, Any]:
        """Get lookup statistics"""
        with self.lock:
            stats = self.stats.copy()

            # Add cache stats if available
            if hasattr(self.cache, 'get_stats'):
                stats['cache_stats'] = self.cache.get_stats()

            # Calculate cache hit rate
            if stats['lookups'] > 0:
                stats['cache_hit_rate'] = stats['cache_hits'] / stats['lookups']
            else:
                stats['cache_hit_rate'] = 0.0

            return stats

    def reset_stats(self):
        """Reset lookup statistics"""
        with self.lock:
            self.stats = {
                'lookups': 0,
                'cache_hits': 0,
                'source_calls': {source.name: 0 for source in self.sources},
                'errors': 0,
                'rate_limits': 0
            }

    def get_available_sources(self) -> List[str]:
        """Get list of available source names"""
        with self.lock:
            return [source.name for source in self.sources]

    def get_rate_limited_sources(self) -> List[str]:
        """Get list of currently rate-limited sources"""
        with self.lock:
            return [source.name for source in self.sources if source.is_rate_limited()]

    def cleanup(self):
        """Cleanup resources"""
        # Close any database connections
        for source in self.sources:
            if hasattr(source, 'close'):
                source.close()

        # Cleanup cache if it has cleanup method
        if hasattr(self.cache, 'cleanup_expired'):
            self.cache.cleanup_expired()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.cleanup()