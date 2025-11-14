"""
Utility functions for IPLookup library
"""

import re
import ipaddress


def is_private_ip(ip):
    """
    Check if an IP address is private/internal
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        # Fallback to regex for IPv4
        private_patterns = [
            r'^192\.168\.',
            r'^10\.',
            r'^172\.(1[6-9]|2[0-9]|3[01])\.',
            r'^127\.',
            r'^169\.254\.',
            r'^::1$',
            r'^fe80:'
        ]
        return any(re.match(pattern, str(ip)) for pattern in private_patterns)


def validate_ip(ip):
    """
    Validate if a string is a valid IP address
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def format_bytes(bytes_count):
    """
    Convert bytes to human readable format
    """
    if bytes_count >= 1073741824:  # GB
        return f"{bytes_count // 1073741824}GB"
    elif bytes_count >= 1048576:  # MB
        return f"{bytes_count // 1048576}MB"
    elif bytes_count >= 1024:  # KB
        return f"{bytes_count // 1024}KB"
    else:
        return f"{bytes_count}B"


def extract_country_code(data, *fields):
    """
    Extract country code from API response using multiple possible field names
    """
    for field in fields:
        if field in data and data[field]:
            return str(data[field]).upper()[:2]
    return "??"


def extract_organization(data, *fields):
    """
    Extract organization name from API response
    """
    for field in fields:
        if field in data and data[field]:
            return str(data[field])[:50]

    # Try to extract from ASN if available
    if 'asn' in data and data['asn']:
        return f"AS{data['asn']}"

    return "Unknown"