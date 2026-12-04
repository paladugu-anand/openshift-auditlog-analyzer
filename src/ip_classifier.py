#!/usr/bin/env python3
"""
IP Classifier for identifying internal vs external IP addresses.

Classifies IPs based on RFC1918 private ranges and other reserved ranges.
"""

import ipaddress
from typing import Union


class IPClassifier:
    """Classifier for IP addresses (internal vs external)."""

    # RFC1918 private IPv4 ranges
    RFC1918_RANGES = [
        ipaddress.IPv4Network('10.0.0.0/8'),       # Class A
        ipaddress.IPv4Network('172.16.0.0/12'),    # Class B
        ipaddress.IPv4Network('192.168.0.0/16'),   # Class C
    ]

    # Other reserved IPv4 ranges
    RESERVED_IPV4_RANGES = [
        ipaddress.IPv4Network('127.0.0.0/8'),      # Loopback
        ipaddress.IPv4Network('169.254.0.0/16'),   # Link-local
    ]

    # Reserved IPv6 ranges
    RESERVED_IPV6_RANGES = [
        ipaddress.IPv6Network('fc00::/7'),         # Unique Local Address (ULA)
        ipaddress.IPv6Network('fe80::/10'),        # Link-local
        ipaddress.IPv6Network('::1/128'),          # Loopback
    ]

    @staticmethod
    def is_internal(ip: str) -> bool:
        """
        Check if IP address is internal (RFC1918 or reserved).

        Args:
            ip: IP address string (IPv4 or IPv6)

        Returns:
            True if internal, False if external

        Raises:
            ValueError: If IP address is invalid
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError(f"Invalid IP address: {ip}")

        # Check IPv4
        if ip_obj.version == 4:
            # Check RFC1918
            for network in IPClassifier.RFC1918_RANGES:
                if ip_obj in network:
                    return True

            # Check reserved ranges
            for network in IPClassifier.RESERVED_IPV4_RANGES:
                if ip_obj in network:
                    return True

            return False

        # Check IPv6
        elif ip_obj.version == 6:
            for network in IPClassifier.RESERVED_IPV6_RANGES:
                if ip_obj in network:
                    return True

            return False

        return False

    @staticmethod
    def classify(ip: str) -> str:
        """
        Classify IP address as 'internal' or 'external'.

        Args:
            ip: IP address string (IPv4 or IPv6)

        Returns:
            'internal' or 'external'

        Raises:
            ValueError: If IP address is invalid
        """
        return 'internal' if IPClassifier.is_internal(ip) else 'external'


def main():
    """CLI entry point for testing."""
    import sys

    if len(sys.argv) < 2:
        print("Usage: ip_classifier.py <ip-address>")
        sys.exit(1)

    ip = sys.argv[1]

    try:
        classification = IPClassifier.classify(ip)
        print(f"{ip} -> {classification}")
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
