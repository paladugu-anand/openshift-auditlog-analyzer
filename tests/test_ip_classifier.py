#!/usr/bin/env python3
"""
Unit tests for IPClassifier.
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from ip_classifier import IPClassifier


def test_rfc1918_class_a():
    """Test RFC1918 Class A (10.0.0.0/8)."""
    assert IPClassifier.is_internal('10.0.0.1') == True
    assert IPClassifier.is_internal('10.255.255.255') == True
    assert IPClassifier.classify('10.128.0.5') == 'internal'
    print("✓ test_rfc1918_class_a passed")


def test_rfc1918_class_b():
    """Test RFC1918 Class B (172.16.0.0/12)."""
    assert IPClassifier.is_internal('172.16.0.1') == True
    assert IPClassifier.is_internal('172.31.255.255') == True
    assert IPClassifier.classify('172.20.10.5') == 'internal'
    print("✓ test_rfc1918_class_b passed")


def test_rfc1918_class_c():
    """Test RFC1918 Class C (192.168.0.0/16)."""
    assert IPClassifier.is_internal('192.168.0.1') == True
    assert IPClassifier.is_internal('192.168.255.255') == True
    assert IPClassifier.classify('192.168.1.100') == 'internal'
    print("✓ test_rfc1918_class_c passed")


def test_localhost():
    """Test localhost (127.0.0.0/8)."""
    assert IPClassifier.is_internal('127.0.0.1') == True
    assert IPClassifier.is_internal('127.255.255.255') == True
    assert IPClassifier.classify('127.0.0.1') == 'internal'
    print("✓ test_localhost passed")


def test_link_local():
    """Test link-local (169.254.0.0/16)."""
    assert IPClassifier.is_internal('169.254.0.1') == True
    assert IPClassifier.is_internal('169.254.255.255') == True
    assert IPClassifier.classify('169.254.169.254') == 'internal'
    print("✓ test_link_local passed")


def test_public_ipv4():
    """Test public IPv4 addresses."""
    assert IPClassifier.is_internal('8.8.8.8') == False
    assert IPClassifier.is_internal('1.1.1.1') == False
    assert IPClassifier.classify('203.0.113.42') == 'external'
    assert IPClassifier.classify('198.51.100.5') == 'external'
    print("✓ test_public_ipv4 passed")


def test_ipv6_ula():
    """Test IPv6 Unique Local Address (fc00::/7)."""
    assert IPClassifier.is_internal('fc00::1') == True
    assert IPClassifier.is_internal('fd00::1') == True
    assert IPClassifier.classify('fc00:1234::1') == 'internal'
    print("✓ test_ipv6_ula passed")


def test_ipv6_link_local():
    """Test IPv6 link-local (fe80::/10)."""
    assert IPClassifier.is_internal('fe80::1') == True
    assert IPClassifier.is_internal('fe80::abcd:ef01') == True
    assert IPClassifier.classify('fe80::1') == 'internal'
    print("✓ test_ipv6_link_local passed")


def test_ipv6_loopback():
    """Test IPv6 loopback (::1)."""
    assert IPClassifier.is_internal('::1') == True
    assert IPClassifier.classify('::1') == 'internal'
    print("✓ test_ipv6_loopback passed")


def test_public_ipv6():
    """Test public IPv6 addresses."""
    assert IPClassifier.is_internal('2001:4860:4860::8888') == False
    assert IPClassifier.classify('2001:db8::1') == 'external'
    print("✓ test_public_ipv6 passed")


def test_invalid_ip():
    """Test invalid IP address."""
    try:
        IPClassifier.is_internal('not-an-ip')
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert 'Invalid IP address' in str(e)
    print("✓ test_invalid_ip passed")


def test_edge_cases():
    """Test edge cases around RFC1918 boundaries."""
    # Just outside RFC1918 ranges
    assert IPClassifier.is_internal('11.0.0.1') == False
    assert IPClassifier.is_internal('172.15.255.255') == False
    assert IPClassifier.is_internal('172.32.0.1') == False
    assert IPClassifier.is_internal('192.167.255.255') == False
    assert IPClassifier.is_internal('192.169.0.1') == False
    print("✓ test_edge_cases passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning IPClassifier tests...\n")

    test_rfc1918_class_a()
    test_rfc1918_class_b()
    test_rfc1918_class_c()
    test_localhost()
    test_link_local()
    test_public_ipv4()
    test_ipv6_ula()
    test_ipv6_link_local()
    test_ipv6_loopback()
    test_public_ipv6()
    test_invalid_ip()
    test_edge_cases()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
