"""
Various data sources for IP geolocation lookup
"""

import time
import json
import requests
from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from .exceptions import RateLimitError, SourceUnavailableError, InvalidIPError
from .utils import validate_ip, extract_country_code, extract_organization


class LookupSource(ABC):
    """Abstract base class for IP lookup sources"""

    def __init__(self, name: str, timeout: int = 5):
        self.name = name
        self.timeout = timeout
        self.rate_limit_until = 0

    @abstractmethod
    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        Lookup IP address information
        Returns dict with at least: country, org, source
        """
        pass

    def is_rate_limited(self) -> bool:
        """Check if source is currently rate limited"""
        return time.time() < self.rate_limit_until

    def set_rate_limit(self, retry_after: int = 60):
        """Set rate limit with retry delay"""
        self.rate_limit_until = time.time() + retry_after

    def _validate_ip(self, ip: str):
        """Validate IP address"""
        if not validate_ip(ip):
            raise InvalidIPError(f"Invalid IP address: {ip}")


class MaxMindSource(LookupSource):
    """MaxMind GeoIP2 database lookup source"""

    def __init__(self, db_path: str = "GeoLite2-City.mmdb"):
        super().__init__("MaxMind")
        self.db_path = db_path
        self.reader = None
        self._init_database()

    def _init_database(self):
        """Initialize MaxMind database reader"""
        try:
            import geoip2.database
            import geoip2.errors
            self.geoip2 = geoip2
        except ImportError:
            raise SourceUnavailableError("MaxMind library not installed. Install with: pip install geoip2")

        try:
            self.reader = self.geoip2.database.Reader(self.db_path)
        except FileNotFoundError:
            raise SourceUnavailableError(f"MaxMind database not found: {self.db_path}")
        except Exception as e:
            raise SourceUnavailableError(f"Failed to load MaxMind database: {e}")

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Lookup IP using MaxMind database"""
        if not self.reader:
            return None

        try:
            self._validate_ip(ip)
            response = self.reader.city(ip)

            # Extract country
            country = response.country.iso_code or '??'

            # Extract organization from ASN if available
            org = "Unknown"
            if (hasattr(response, 'traits') and
                response.traits.autonomous_system_number):
                asn = response.traits.autonomous_system_number
                if (hasattr(response, 'traits') and
                    response.traits.autonomous_system_organization):
                    org = response.traits.autonomous_system_organization[:50]
                else:
                    org = f"AS{asn}"

            return {
                'country': country,
                'org': org,
                'source': self.name,
                'database': self.db_path
            }

        except self.geoip2.errors.AddressNotFoundError:
            return {'country': '??', 'org': 'Unknown', 'source': self.name}
        except Exception as e:
            return None

    def close(self):
        """Close database connection"""
        if self.reader:
            self.reader.close()


class IPAPISource(LookupSource):
    """ip-api.com lookup source (free, unlimited)"""

    def __init__(self, base_url: str = "http://ip-api.com/json"):
        super().__init__("ip-api.com")
        self.base_url = base_url

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Lookup IP using ip-api.com"""
        if self.is_rate_limited():
            return None

        try:
            self._validate_ip(ip)

            url = f"{self.base_url}/{ip}"
            params = {
                'fields': 'status,countryCode,country,org,as,query,message'
            }

            response = requests.get(url, params=params, timeout=self.timeout)
            response.raise_for_status()

            data = response.json()

            if data.get('status') != 'success':
                if data.get('message') and 'rate' in data.get('message', '').lower():
                    self.set_rate_limit(60)
                    raise RateLimitError(f"Rate limited: {data.get('message')}")
                return None

            country = extract_country_code(data, 'countryCode')
            org = extract_organization(data, 'org', 'as')

            return {
                'country': country,
                'org': org,
                'source': self.name,
                'api_response': data
            }

        except requests.exceptions.RequestException as e:
            return None
        except RateLimitError:
            raise
        except Exception:
            return None


class IPAPICOSource(LookupSource):
    """ipapi.co lookup source"""

    def __init__(self, base_url: str = "https://ipapi.co"):
        super().__init__("ipapi.co")
        self.base_url = base_url

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Lookup IP using ipapi.co"""
        if self.is_rate_limited():
            return None

        try:
            self._validate_ip(ip)

            url = f"{self.base_url}/{ip}/json/"
            response = requests.get(url, timeout=self.timeout)

            if response.status_code == 429:
                self.set_rate_limit(60)
                raise RateLimitError("Rate limited by ipapi.co")

            response.raise_for_status()
            data = response.json()

            country = extract_country_code(data, 'country_code')
            org = extract_organization(data, 'org')

            return {
                'country': country,
                'org': org,
                'source': self.name,
                'api_response': data
            }

        except requests.exceptions.RequestException:
            return None
        except RateLimitError:
            raise
        except Exception:
            return None


class IPInfoSource(LookupSource):
    """ipinfo.io lookup source"""

    def __init__(self, base_url: str = "https://ipinfo.io", token: str = None):
        super().__init__("ipinfo.io")
        self.base_url = base_url
        self.token = token

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Lookup IP using ipinfo.io"""
        if self.is_rate_limited():
            return None

        try:
            self._validate_ip(ip)

            url = f"{self.base_url}/{ip}/json"
            headers = {}
            if self.token:
                headers['Authorization'] = f"Bearer {self.token}"

            response = requests.get(url, headers=headers, timeout=self.timeout)

            if response.status_code == 429:
                self.set_rate_limit(60)
                raise RateLimitError("Rate limited by ipinfo.io")

            response.raise_for_status()
            data = response.json()

            country = extract_country_code(data, 'country')
            org = extract_organization(data, 'org')

            return {
                'country': country,
                'org': org,
                'source': self.name,
                'api_response': data
            }

        except requests.exceptions.RequestException:
            return None
        except RateLimitError:
            raise
        except Exception:
            return None


class IPGeolocationSource(LookupSource):
    """ipgeolocation.io lookup source"""

    def __init__(self, api_key: str = "free"):
        super().__init__("ipgeolocation.io")
        self.api_key = api_key

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Lookup IP using ipgeolocation.io"""
        if self.is_rate_limited():
            return None

        try:
            self._validate_ip(ip)

            url = "https://api.ipgeolocation.io/ipgeo"
            params = {
                'apiKey': self.api_key,
                'ip': ip
            }

            response = requests.get(url, params=params, timeout=self.timeout)

            if response.status_code == 429:
                self.set_rate_limit(3600)  # 1 hour for free tier
                raise RateLimitError("Rate limited by ipgeolocation.io")

            response.raise_for_status()
            data = response.json()

            country = extract_country_code(data, 'country_code2', 'country_code')
            org = extract_organization(data, 'organization')

            return {
                'country': country,
                'org': org,
                'source': self.name,
                'api_response': data
            }

        except requests.exceptions.RequestException:
            return None
        except RateLimitError:
            raise
        except Exception:
            return None


class FreeGeoIPSource(LookupSource):
    """freegeoip.app lookup source"""

    def __init__(self, base_url: str = "https://freegeoip.app"):
        super().__init__("freegeoip.app")
        self.base_url = base_url

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Lookup IP using freegeoip.app"""
        if self.is_rate_limited():
            return None

        try:
            self._validate_ip(ip)

            url = f"{self.base_url}/json/{ip}"
            response = requests.get(url, timeout=self.timeout)

            if response.status_code == 429:
                self.set_rate_limit(60)
                raise RateLimitError("Rate limited by freegeoip.app")

            response.raise_for_status()
            data = response.json()

            country = extract_country_code(data, 'country_code')
            org = "Unknown"  # This API doesn't provide org info

            return {
                'country': country,
                'org': org,
                'source': self.name,
                'api_response': data
            }

        except requests.exceptions.RequestException:
            return None
        except RateLimitError:
            raise
        except Exception:
            return None