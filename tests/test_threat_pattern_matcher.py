#!/usr/bin/env python3
"""
Unit tests for ThreatPatternMatcher.
"""

import sys
import os
from datetime import datetime, timedelta

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from threat_pattern_matcher import ThreatPatternMatcher, Finding
from config import Config


class MockEvent:
    """Mock event for testing."""
    def __init__(self, actor='admin', verb='get', resource='pods',
                 resource_name='test-pod', namespace='default',
                 response_code=200, source_ip='10.0.0.1',
                 timestamp=None, subresource=''):
        self.actor = actor
        self.verb = verb
        self.resource = resource
        self.resource_name = resource_name
        self.namespace = namespace
        self.response_code = response_code
        self.source_ip = source_ip
        self.timestamp = timestamp or datetime(2026, 12, 4, 14, 0, 0)
        self.subresource = subresource


def test_external_ip_secrets():
    """Test detecting external IP accessing secrets."""
    events = [
        MockEvent(actor='attacker', resource='secrets', source_ip='8.8.8.8'),  # External
        MockEvent(actor='admin', resource='secrets', source_ip='10.0.0.1'),     # Internal
    ]

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('external_ip_secrets', events)

    assert len(findings) == 1
    assert findings[0].actor == 'attacker'
    assert findings[0].severity == 'critical'
    assert '8.8.8.8' in findings[0].metadata['external_ips']

    print("✓ test_external_ip_secrets passed")


def test_clusterrolebinding_creation():
    """Test detecting ClusterRoleBinding creation."""
    events = [
        MockEvent(actor='admin', verb='create', resource='clusterrolebindings', resource_name='new-admin'),
        MockEvent(actor='admin', verb='get', resource='clusterrolebindings'),  # Not create
    ]

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('clusterrolebinding_creation', events)

    assert len(findings) == 1
    assert findings[0].count == 1
    assert findings[0].severity == 'critical'
    assert 'new-admin' in findings[0].metadata['created_bindings']

    print("✓ test_clusterrolebinding_creation passed")


def test_pods_exec_external():
    """Test detecting pods/exec from external IP."""
    events = [
        MockEvent(actor='attacker', resource='pods', subresource='exec', source_ip='8.8.8.8'),  # External
        MockEvent(actor='admin', resource='pods', subresource='exec', source_ip='10.0.0.1'),    # Internal
    ]

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('pods_exec_external', events)

    assert len(findings) == 1
    assert findings[0].actor == 'attacker'
    assert findings[0].severity == 'critical'
    assert '8.8.8.8' in findings[0].metadata['external_ips']

    print("✓ test_pods_exec_external passed")


def test_secret_enumeration():
    """Test detecting secret enumeration."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create 15 secret accesses in 5 minutes (above threshold of 10)
    events = []
    for i in range(15):
        events.append(MockEvent(
            actor='scanner',
            verb='get',
            resource='secrets',
            resource_name=f'secret-{i}',
            timestamp=base_time + timedelta(seconds=i*10)
        ))

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('secret_enumeration', events)

    assert len(findings) == 1
    assert findings[0].actor == 'scanner'
    assert findings[0].count == 15
    assert findings[0].severity == 'high'
    assert findings[0].metadata['unique_secrets'] == 15

    print("✓ test_secret_enumeration passed")


def test_reconnaissance():
    """Test detecting reconnaissance (403 bursts)."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create 25 × 403 responses in 1 minute (above threshold of 20)
    events = []
    for i in range(25):
        events.append(MockEvent(
            actor='probe',
            verb='get',
            resource='secrets' if i % 2 == 0 else 'pods',
            response_code=403,
            timestamp=base_time + timedelta(seconds=i*2)
        ))

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('reconnaissance', events)

    assert len(findings) == 1
    assert findings[0].actor == 'probe'
    assert findings[0].count == 25
    assert findings[0].severity == 'high'
    assert 'resources_probed' in findings[0].metadata

    print("✓ test_reconnaissance passed")


def test_rbac_probe():
    """Test detecting RBAC resource probing."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create 25 × 403 on RBAC resources in 1 minute
    events = []
    rbac_resources = ['roles', 'rolebindings', 'clusterroles', 'clusterrolebindings']
    for i in range(25):
        events.append(MockEvent(
            actor='probe',
            verb='get',
            resource=rbac_resources[i % 4],
            response_code=403,
            timestamp=base_time + timedelta(seconds=i*2)
        ))

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('rbac_probe', events)

    assert len(findings) == 1
    assert findings[0].actor == 'probe'
    assert findings[0].count == 25
    assert findings[0].severity == 'high'

    print("✓ test_rbac_probe passed")


def test_anonymous_burst():
    """Test detecting anonymous request bursts."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create 25 anonymous requests in 1 minute
    events = []
    for i in range(25):
        events.append(MockEvent(
            actor='system:anonymous',
            verb='get',
            resource='namespaces',
            timestamp=base_time + timedelta(seconds=i*2)
        ))

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('anonymous_burst', events)

    assert len(findings) == 1
    assert findings[0].actor == 'system:anonymous'
    assert findings[0].count == 25
    assert findings[0].severity == 'high'

    print("✓ test_anonymous_burst passed")


def test_pods_exec_internal():
    """Test detecting pods/exec from internal IP."""
    events = [
        MockEvent(actor='admin', resource='pods', subresource='exec', source_ip='10.0.0.1'),
        MockEvent(actor='admin', resource='pods', subresource='exec', source_ip='10.0.0.1'),
    ]

    matcher = ThreatPatternMatcher()
    findings = matcher.match_pattern('pods_exec_internal', events)

    assert len(findings) == 1
    assert findings[0].actor == 'admin'
    assert findings[0].count == 2
    assert findings[0].severity == 'medium'

    print("✓ test_pods_exec_internal passed")


def test_match_all():
    """Test matching all patterns."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    events = []

    # External IP secrets (CRITICAL)
    events.append(MockEvent(actor='attacker', resource='secrets', source_ip='8.8.8.8'))

    # Secret enumeration (HIGH) - 15 events
    for i in range(15):
        events.append(MockEvent(
            actor='scanner',
            verb='get',
            resource='secrets',
            timestamp=base_time + timedelta(seconds=i*10)
        ))

    # Reconnaissance (HIGH) - 25 × 403
    for i in range(25):
        events.append(MockEvent(
            actor='probe',
            verb='get',
            resource='namespaces',
            response_code=403,
            timestamp=base_time + timedelta(seconds=i*2)
        ))

    matcher = ThreatPatternMatcher()
    findings = matcher.match_all(events)

    # Should find multiple patterns
    assert len(findings) >= 3

    # Should be sorted by severity (critical first)
    assert findings[0].severity == 'critical'

    print("✓ test_match_all passed")


def test_no_findings():
    """Test clean events with no threats."""
    events = [
        MockEvent(actor='admin', resource='pods', source_ip='10.0.0.1'),
        MockEvent(actor='developer', resource='configmaps', source_ip='10.0.1.5'),
    ]

    matcher = ThreatPatternMatcher()
    findings = matcher.match_all(events)

    # Should find no threats in clean events
    assert len(findings) == 0

    print("✓ test_no_findings passed")


def test_finding_object():
    """Test Finding object creation."""
    finding = Finding(
        pattern='test_pattern',
        severity='high',
        description='Test finding',
        actor='test-actor'
    )
    finding.count = 10

    repr_str = repr(finding)
    assert 'test_pattern' in repr_str
    assert 'high' in repr_str
    assert 'test-actor' in repr_str

    print("✓ test_finding_object passed")


def test_custom_config():
    """Test using custom config for thresholds."""
    config = Config()
    # Lower threshold for testing
    config.thresholds['secret_enumeration'] = (5, 300)

    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create only 7 secret accesses (below default threshold of 10, above custom threshold of 5)
    events = []
    for i in range(7):
        events.append(MockEvent(
            actor='scanner',
            verb='get',
            resource='secrets',
            timestamp=base_time + timedelta(seconds=i*10)
        ))

    matcher = ThreatPatternMatcher(config=config)
    findings = matcher.match_pattern('secret_enumeration', events)

    # Should detect with custom threshold
    assert len(findings) == 1
    assert findings[0].count == 7

    print("✓ test_custom_config passed")


def test_empty_events():
    """Test handling empty event list."""
    matcher = ThreatPatternMatcher()
    findings = matcher.match_all([])

    assert len(findings) == 0

    print("✓ test_empty_events passed")


def test_severity_ordering():
    """Test findings are ordered by severity."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    events = []

    # Medium finding
    events.append(MockEvent(actor='admin', resource='pods', subresource='exec', source_ip='10.0.0.1'))
    events.append(MockEvent(actor='admin', resource='pods', subresource='exec', source_ip='10.0.0.1'))

    # Critical finding
    events.append(MockEvent(actor='attacker', resource='secrets', source_ip='8.8.8.8'))

    # High finding
    for i in range(15):
        events.append(MockEvent(
            actor='scanner',
            verb='get',
            resource='secrets',
            timestamp=base_time + timedelta(seconds=i*10)
        ))

    matcher = ThreatPatternMatcher()
    findings = matcher.match_all(events)

    # Should be ordered: critical, high, medium
    severities = [f.severity for f in findings]
    assert severities[0] == 'critical'

    print("✓ test_severity_ordering passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning ThreatPatternMatcher tests...\n")

    test_external_ip_secrets()
    test_clusterrolebinding_creation()
    test_pods_exec_external()
    test_secret_enumeration()
    test_reconnaissance()
    test_rbac_probe()
    test_anonymous_burst()
    test_pods_exec_internal()
    test_match_all()
    test_no_findings()
    test_finding_object()
    test_custom_config()
    test_empty_events()
    test_severity_ordering()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
