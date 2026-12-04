#!/usr/bin/env python3
"""
Unit tests for EventFilter.
"""

import sys
import os
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from event_filter import EventFilter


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


def test_filter_by_actor_exact():
    """Test filtering by exact actor match."""
    events = [
        MockEvent(actor='admin'),
        MockEvent(actor='developer'),
        MockEvent(actor='admin'),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_actor(iter(events), 'admin'))

    assert len(result) == 2
    assert all(e.actor == 'admin' for e in result)

    print("✓ test_filter_by_actor_exact passed")


def test_filter_by_actor_partial():
    """Test filtering by partial actor match (ServiceAccount)."""
    events = [
        MockEvent(actor='system:serviceaccount:openshift-operators:test-operator'),
        MockEvent(actor='system:serviceaccount:default:builder'),
        MockEvent(actor='admin'),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_actor(iter(events), 'test-operator'))

    assert len(result) == 1
    assert 'test-operator' in result[0].actor

    print("✓ test_filter_by_actor_partial passed")


def test_filter_by_resource_type():
    """Test filtering by resource type only."""
    events = [
        MockEvent(resource='secrets', resource_name='token1'),
        MockEvent(resource='pods', resource_name='app1'),
        MockEvent(resource='secrets', resource_name='token2'),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_resource(iter(events), 'secrets'))

    assert len(result) == 2
    assert all(e.resource == 'secrets' for e in result)

    print("✓ test_filter_by_resource_type passed")


def test_filter_by_resource_name():
    """Test filtering by resource/name."""
    events = [
        MockEvent(resource='secrets', resource_name='db-password'),
        MockEvent(resource='secrets', resource_name='api-key'),
        MockEvent(resource='pods', resource_name='db-password'),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_resource(iter(events), 'secrets/db-password'))

    assert len(result) == 1
    assert result[0].resource == 'secrets'
    assert result[0].resource_name == 'db-password'

    print("✓ test_filter_by_resource_name passed")


def test_filter_by_verb():
    """Test filtering by verb."""
    events = [
        MockEvent(verb='get'),
        MockEvent(verb='delete'),
        MockEvent(verb='get'),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_verb(iter(events), 'get'))

    assert len(result) == 2
    assert all(e.verb == 'get' for e in result)

    print("✓ test_filter_by_verb passed")


def test_filter_by_namespace():
    """Test filtering by namespace."""
    events = [
        MockEvent(namespace='production'),
        MockEvent(namespace='staging'),
        MockEvent(namespace='production'),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_namespace(iter(events), 'production'))

    assert len(result) == 2
    assert all(e.namespace == 'production' for e in result)

    print("✓ test_filter_by_namespace passed")


def test_filter_by_timeframe():
    """Test filtering by time range."""
    events = [
        MockEvent(timestamp=datetime(2026, 12, 4, 13, 0, 0)),  # Before
        MockEvent(timestamp=datetime(2026, 12, 4, 14, 0, 0)),  # In range
        MockEvent(timestamp=datetime(2026, 12, 4, 15, 0, 0)),  # In range
        MockEvent(timestamp=datetime(2026, 12, 4, 16, 0, 0)),  # After
    ]

    filter = EventFilter()
    result = list(filter.filter_by_timeframe(
        iter(events),
        start=datetime(2026, 12, 4, 14, 0, 0),
        end=datetime(2026, 12, 4, 15, 0, 0)
    ))

    assert len(result) == 2
    assert all(datetime(2026, 12, 4, 14, 0, 0) <= e.timestamp <= datetime(2026, 12, 4, 15, 0, 0)
               for e in result)

    print("✓ test_filter_by_timeframe passed")


def test_filter_by_response_code():
    """Test filtering by response code."""
    events = [
        MockEvent(response_code=200),
        MockEvent(response_code=403),
        MockEvent(response_code=200),
        MockEvent(response_code=404),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_response_code(iter(events), 403))

    assert len(result) == 1
    assert result[0].response_code == 403

    print("✓ test_filter_by_response_code passed")


def test_filter_by_source_internal():
    """Test filtering by internal source IPs."""
    events = [
        MockEvent(source_ip='10.0.0.1'),      # Internal
        MockEvent(source_ip='8.8.8.8'),       # External
        MockEvent(source_ip='192.168.1.1'),   # Internal
        MockEvent(source_ip='1.1.1.1'),       # External
    ]

    filter = EventFilter()
    result = list(filter.filter_by_source(iter(events), 'internal'))

    assert len(result) == 2
    assert result[0].source_ip == '10.0.0.1'
    assert result[1].source_ip == '192.168.1.1'

    print("✓ test_filter_by_source_internal passed")


def test_filter_by_source_external():
    """Test filtering by external source IPs."""
    events = [
        MockEvent(source_ip='10.0.0.1'),      # Internal
        MockEvent(source_ip='8.8.8.8'),       # External
        MockEvent(source_ip='192.168.1.1'),   # Internal
    ]

    filter = EventFilter()
    result = list(filter.filter_by_source(iter(events), 'external'))

    assert len(result) == 1
    assert result[0].source_ip == '8.8.8.8'

    print("✓ test_filter_by_source_external passed")


def test_filter_by_subresource():
    """Test filtering by subresource."""
    events = [
        MockEvent(resource='pods', subresource='exec'),
        MockEvent(resource='pods', subresource=''),
        MockEvent(resource='pods', subresource='exec'),
        MockEvent(resource='pods', subresource='attach'),
    ]

    filter = EventFilter()
    result = list(filter.filter_by_subresource(iter(events), 'exec'))

    assert len(result) == 2
    assert all(e.subresource == 'exec' for e in result)

    print("✓ test_filter_by_subresource passed")


def test_apply_filters_multiple():
    """Test applying multiple filters together."""
    events = [
        MockEvent(actor='admin', resource='secrets', namespace='production', response_code=200),
        MockEvent(actor='admin', resource='secrets', namespace='staging', response_code=200),
        MockEvent(actor='admin', resource='pods', namespace='production', response_code=200),
        MockEvent(actor='developer', resource='secrets', namespace='production', response_code=403),
    ]

    filter = EventFilter()
    result = list(filter.apply_filters(iter(events), {
        'actor': 'admin',
        'resource': 'secrets',
        'namespace': 'production',
        'response_code': 200,
    }))

    assert len(result) == 1
    assert result[0].actor == 'admin'
    assert result[0].resource == 'secrets'
    assert result[0].namespace == 'production'
    assert result[0].response_code == 200

    print("✓ test_apply_filters_multiple passed")


def test_apply_filters_empty_result():
    """Test filters returning no results."""
    events = [
        MockEvent(actor='admin'),
        MockEvent(actor='developer'),
    ]

    filter = EventFilter()
    result = list(filter.apply_filters(iter(events), {
        'actor': 'nonexistent',
    }))

    assert len(result) == 0

    print("✓ test_apply_filters_empty_result passed")


def test_chaining_efficiency():
    """Test that filters chain without loading all into memory."""
    # Create large stream
    def event_generator():
        for i in range(1000):
            yield MockEvent(actor=f'user-{i % 10}')

    filter = EventFilter()

    # Chain filters - should not load all 1000 into memory
    result = filter.filter_by_actor(event_generator(), 'user-5')

    # Count results
    count = sum(1 for _ in result)

    assert count == 100  # 1000 events / 10 unique actors

    print("✓ test_chaining_efficiency passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning EventFilter tests...\n")

    test_filter_by_actor_exact()
    test_filter_by_actor_partial()
    test_filter_by_resource_type()
    test_filter_by_resource_name()
    test_filter_by_verb()
    test_filter_by_namespace()
    test_filter_by_timeframe()
    test_filter_by_response_code()
    test_filter_by_source_internal()
    test_filter_by_source_external()
    test_filter_by_subresource()
    test_apply_filters_multiple()
    test_apply_filters_empty_result()
    test_chaining_efficiency()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
