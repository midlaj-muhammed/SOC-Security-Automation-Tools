"""
Validation utilities for SOC automation tools.
Provides functions to validate IPs, domains, file paths, etc.
"""

import re
import ipaddress
from pathlib import Path
from typing import Union, Optional
from urllib.parse import urlparse


def is_valid_ipv4(ip: str) -> bool:
    """
    Validate IPv4 address.
    
    Args:
        ip: IP address string
        
    Returns:
        True if valid IPv4, False otherwise
    """
    try:
        ipaddress.IPv4Address(ip)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def is_valid_ipv6(ip: str) -> bool:
    """
    Validate IPv6 address.
    
    Args:
        ip: IP address string
        
    Returns:
        True if valid IPv6, False otherwise
    """
    try:
        ipaddress.IPv6Address(ip)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def is_valid_ip(ip: str) -> bool:
    """
    Validate IP address (IPv4 or IPv6).
    
    Args:
        ip: IP address string
        
    Returns:
        True if valid IP, False otherwise
    """
    return is_valid_ipv4(ip) or is_valid_ipv6(ip)


def is_private_ip(ip: str) -> bool:
    """
    Check if IP address is private/internal.
    
    Args:
        ip: IP address string
        
    Returns:
        True if private IP, False otherwise
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private
    except ValueError:
        return False


def is_valid_domain(domain: str) -> bool:
    """
    Validate domain name.
    
    Args:
        domain: Domain name string
        
    Returns:
        True if valid domain, False otherwise
    """
    # Basic domain validation regex
    pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return bool(re.match(pattern, domain))


def is_valid_url(url: str) -> bool:
    """
    Validate URL.
    
    Args:
        url: URL string
        
    Returns:
        True if valid URL, False otherwise
    """
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def is_valid_port(port: Union[int, str]) -> bool:
    """
    Validate port number.
    
    Args:
        port: Port number (int or string)
        
    Returns:
        True if valid port (1-65535), False otherwise
    """
    try:
        port_num = int(port)
        return 1 <= port_num <= 65535
    except (ValueError, TypeError):
        return False


def is_valid_file_path(path: Union[str, Path], must_exist: bool = False) -> bool:
    """
    Validate file path.
    
    Args:
        path: File path
        must_exist: If True, check if file exists
        
    Returns:
        True if valid path, False otherwise
    """
    try:
        path_obj = Path(path)
        if must_exist:
            return path_obj.exists() and path_obj.is_file()
        return True
    except Exception:
        return False


def is_valid_email(email: str) -> bool:
    """
    Validate email address.
    
    Args:
        email: Email address string
        
    Returns:
        True if valid email, False otherwise
    """
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename by removing dangerous characters.
    
    Args:
        filename: Original filename
        
    Returns:
        Sanitized filename
    """
    # Remove path separators and dangerous characters
    sanitized = re.sub(r'[/\\:*?"<>|]', '_', filename)
    # Remove leading/trailing dots and spaces
    sanitized = sanitized.strip('. ')
    return sanitized or 'unnamed'


def extract_ip_from_string(text: str) -> Optional[str]:
    """
    Extract first IP address from string.
    
    Args:
        text: Text containing IP address
        
    Returns:
        First valid IP found, or None
    """
    # IPv4 pattern
    ipv4_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    match = re.search(ipv4_pattern, text)
    if match:
        ip = match.group()
        if is_valid_ipv4(ip):
            return ip
    return None


def normalize_ip(ip: str) -> Optional[str]:
    """
    Normalize IP address format.
    
    Args:
        ip: IP address string
        
    Returns:
        Normalized IP or None if invalid
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
        return str(ip_obj)
    except ValueError:
        return None
