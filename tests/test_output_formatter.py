#!/usr/bin/env python3
"""
Unit tests for OutputFormatter.
"""

import sys
import os
import json
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from output_formatter import OutputFormatter


class MockEvent:
    """Mock event for testing."""
    def __init__(self, actor='admin', verb='get', resource='pods',
                 resource_name='test-pod', response_code=200):
        self.timestamp = datetime(2026, 12, 4, 14, 23, 45)
        self.actor = actor
        self.verb = verb
        self.resource = resource
        self.resource_name = resource_name
        self.subresource = ''
        self.response_code = response_code


class MockFinding:
    """Mock finding for testing."""
    def __init__(self, severity='high', description='Test finding', actor='admin'):
        self.severity = severity
        self.description = description
        self.actor = actor
        self.count = 1
        self.events = []
        self.metadata = {}


def test_format_timeline_basic():
    """Test basic timeline formatting."""
    events = [
        MockEvent(actor='admin', verb='get', resource='pods', resource_name='app-1', response_code=200),
        MockEvent(actor='developer', verb='delete', resource='secrets', resource_name='token', response_code=200),
    ]

    output = OutputFormatter.format_timeline(events)

    assert 'Timeline:' in output
    assert 'admin' in output
    assert 'developer' in output
    assert 'pods/app-1' in output
    assert 'secrets/token' in output
    assert 'Total: 2 events' in output

    print("✓ test_format_timeline_basic passed")


def test_format_timeline_empty():
    """Test timeline with no events."""
    events = []
    output = OutputFormatter.format_timeline(events)

    assert 'No events found' in output

    print("✓ test_format_timeline_empty passed")


def test_format_timeline_truncation():
    """Test timeline truncation with max_rows."""
    events = [MockEvent() for _ in range(10)]
    output = OutputFormatter.format_timeline(events, max_rows=5)

    assert 'showing first 5 of 10' in output
    assert 'Total: 10 events' in output

    print("✓ test_format_timeline_truncation passed")


def test_format_findings_empty():
    """Test findings with no threats."""
    findings = []
    output = OutputFormatter.format_findings(findings)

    assert 'No threats detected' in output

    print("✓ test_format_findings_empty passed")


def test_format_findings_by_severity():
    """Test findings grouped by severity."""
    findings = [
        MockFinding(severity='critical', description='External IP accessing secrets'),
        MockFinding(severity='high', description='Secret enumeration detected'),
        MockFinding(severity='medium', description='Off-hours activity'),
    ]

    output = OutputFormatter.format_findings(findings)

    # Check severity headers appear in order
    assert '🔴 CRITICAL' in output
    assert '🟠 HIGH' in output
    assert '🟡 MEDIUM' in output

    # Check descriptions
    assert 'External IP accessing secrets' in output
    assert 'Secret enumeration detected' in output
    assert 'Off-hours activity' in output

    # Check total
    assert 'Total findings: 3' in output

    print("✓ test_format_findings_by_severity passed")


def test_format_findings_with_events():
    """Test findings with event details."""
    finding = MockFinding(severity='critical', description='Test threat', actor='attacker')
    finding.events = [MockEvent(actor='attacker', resource='secrets', response_code=403)]
    finding.metadata = {'threshold': '10 in 300s'}

    findings = [finding]
    output = OutputFormatter.format_findings(findings)

    assert 'Actor: attacker' in output
    assert 'Resource: secrets' in output
    assert 'Response: 403' in output
    assert 'threshold: 10 in 300s' in output

    print("✓ test_format_findings_with_events passed")


def test_format_summary():
    """Test summary formatting."""
    data = {
        'total_events': 1500,
        'unique_actors': 25,
        'critical_findings': 2,
        'high_findings': 5,
    }

    output = OutputFormatter.format_summary(data)

    assert 'Summary:' in output
    assert 'Total Events: 1500' in output
    assert 'Unique Actors: 25' in output
    assert 'Critical Findings: 2' in output

    print("✓ test_format_summary passed")


def test_format_json_object():
    """Test JSON formatting of single object."""
    event = MockEvent(actor='admin', verb='get')

    output = OutputFormatter.format_json(event, pretty=True)
    parsed = json.loads(output)

    assert parsed['actor'] == 'admin'
    assert parsed['verb'] == 'get'
    assert parsed['resource'] == 'pods'

    print("✓ test_format_json_object passed")


def test_format_json_list():
    """Test JSON formatting of list."""
    events = [
        MockEvent(actor='admin'),
        MockEvent(actor='developer'),
    ]

    output = OutputFormatter.format_json(events)
    parsed = json.loads(output)

    assert len(parsed) == 2
    assert parsed[0]['actor'] == 'admin'
    assert parsed[1]['actor'] == 'developer'

    print("✓ test_format_json_list passed")


def test_format_json_compact():
    """Test compact JSON formatting."""
    event = MockEvent()

    output = OutputFormatter.format_json(event, pretty=False)

    # Should be single line
    assert '\n' not in output.strip()
    # Should still be valid JSON
    parsed = json.loads(output)
    assert parsed['actor'] == 'admin'

    print("✓ test_format_json_compact passed")


def test_truncate_long_values():
    """Test truncation of long actor names."""
    long_actor = 'system:serviceaccount:very-long-namespace-name:very-long-service-account-name-that-exceeds-limit'
    event = MockEvent(actor=long_actor)

    output = OutputFormatter.format_timeline([event])

    # Should be truncated with ellipsis
    assert '...' in output

    print("✓ test_truncate_long_values passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning OutputFormatter tests...\n")

    test_format_timeline_basic()
    test_format_timeline_empty()
    test_format_timeline_truncation()
    test_format_findings_empty()
    test_format_findings_by_severity()
    test_format_findings_with_events()
    test_format_summary()
    test_format_json_object()
    test_format_json_list()
    test_format_json_compact()
    test_truncate_long_values()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
