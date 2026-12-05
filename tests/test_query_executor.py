#!/usr/bin/env python3
"""
Unit tests for QueryExecutor.
"""

import sys
import os
from datetime import datetime, timedelta

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from query_executor import QueryExecutor, QueryResult
from query_parser import QueryParser, ParsedQuery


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


def test_execute_trace_query():
    """Test executing trace query."""
    events = [
        MockEvent(actor='admin', verb='get', resource='pods'),
        MockEvent(actor='admin', verb='delete', resource='secrets'),
        MockEvent(actor='developer', verb='get', resource='pods'),
    ]

    # Create query
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert result.query_type == 'trace'
    assert len(result.events) == 2
    assert all(e.actor == 'admin' for e in result.events)

    print("✓ test_execute_trace_query passed")


def test_execute_audit_query():
    """Test executing audit query."""
    events = [
        MockEvent(actor='admin', verb='get', resource='secrets', resource_name='token1'),
        MockEvent(actor='developer', verb='get', resource='secrets', resource_name='token1'),
        MockEvent(actor='admin', verb='delete', resource='secrets', resource_name='token2'),
    ]

    # Create query
    query = ParsedQuery()
    query.query_type = 'audit'
    query.resource = 'secrets'

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert result.query_type == 'audit'
    assert len(result.events) == 3
    assert len(result.metadata['actors']) == 2
    assert 'admin' in result.metadata['actors']
    assert 'developer' in result.metadata['actors']

    print("✓ test_execute_audit_query passed")


def test_execute_verify_query_yes():
    """Test executing verify query (yes case)."""
    events = [
        MockEvent(actor='admin', verb='delete', resource='secrets'),
        MockEvent(actor='developer', verb='get', resource='pods'),
    ]

    # Create query
    query = ParsedQuery()
    query.query_type = 'verify'
    query.actor = 'admin'
    query.verb = 'delete'
    query.resource = 'secrets'

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert result.query_type == 'verify'
    assert result.verified == True
    assert len(result.events) == 1

    print("✓ test_execute_verify_query_yes passed")


def test_execute_verify_query_no():
    """Test executing verify query (no case)."""
    events = [
        MockEvent(actor='admin', verb='get', resource='secrets'),
        MockEvent(actor='developer', verb='get', resource='pods'),
    ]

    # Create query
    query = ParsedQuery()
    query.query_type = 'verify'
    query.actor = 'admin'
    query.verb = 'delete'  # No delete events
    query.resource = 'secrets'

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert result.query_type == 'verify'
    assert result.verified == False
    assert len(result.events) == 0

    print("✓ test_execute_verify_query_no passed")


def test_execute_detect_query():
    """Test executing detect query."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    events = []
    # Create secret enumeration (15 events in 5 minutes)
    for i in range(15):
        events.append(MockEvent(
            actor='scanner',
            verb='get',
            resource='secrets',
            timestamp=base_time + timedelta(seconds=i*10)
        ))

    # Create query
    query = ParsedQuery()
    query.query_type = 'detect'

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert result.query_type == 'detect'
    assert len(result.findings) > 0
    assert result.metadata['total_findings'] > 0

    print("✓ test_execute_detect_query passed")


def test_execute_timeline_query():
    """Test executing timeline query."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    events = [
        MockEvent(actor='admin', resource='secrets', resource_name='token',
                 timestamp=base_time + timedelta(minutes=5)),
        MockEvent(actor='developer', resource='secrets', resource_name='token',
                 timestamp=base_time + timedelta(minutes=10)),
        MockEvent(actor='admin', resource='secrets', resource_name='token',
                 timestamp=base_time),
    ]

    # Create query
    query = ParsedQuery()
    query.query_type = 'timeline'
    query.resource = 'secrets/token'

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert result.query_type == 'timeline'
    assert len(result.events) == 3
    # Should be sorted chronologically
    assert result.events[0].timestamp == base_time
    assert result.events[-1].timestamp == base_time + timedelta(minutes=10)
    assert 'last_access' in result.metadata
    assert 'first_access' in result.metadata

    print("✓ test_execute_timeline_query passed")


def test_query_with_timeframe():
    """Test query with time range filter."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    events = [
        MockEvent(actor='admin', timestamp=base_time),
        MockEvent(actor='admin', timestamp=base_time + timedelta(hours=1)),
        MockEvent(actor='admin', timestamp=base_time + timedelta(hours=2)),
    ]

    # Create query with timeframe
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'
    query.modifiers['start_time'] = base_time
    query.modifiers['end_time'] = base_time + timedelta(hours=1)

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert len(result.events) == 2  # Only events within timeframe

    print("✓ test_query_with_timeframe passed")


def test_query_with_external_modifier():
    """Test query with external IP modifier."""
    events = [
        MockEvent(actor='admin', resource='secrets', source_ip='10.0.0.1'),     # Internal
        MockEvent(actor='attacker', resource='secrets', source_ip='8.8.8.8'),   # External
    ]

    # Create query
    query = ParsedQuery()
    query.query_type = 'trace'
    query.resource = 'secrets'
    query.modifiers['external'] = True

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert len(result.events) == 1
    assert result.events[0].source_ip == '8.8.8.8'

    print("✓ test_query_with_external_modifier passed")


def test_integration_with_query_parser():
    """Test integration with QueryParser."""
    events = [
        MockEvent(actor='rilis', verb='get', resource='pods'),
        MockEvent(actor='admin', verb='get', resource='pods'),
    ]

    # Parse natural language query
    parser = QueryParser()
    query = parser.parse("what did user rilis do?")

    # Execute
    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert result.query_type == 'trace'
    assert len(result.events) == 1
    assert result.events[0].actor == 'rilis'

    print("✓ test_integration_with_query_parser passed")


def test_empty_events():
    """Test executing query with no events."""
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'

    executor = QueryExecutor()
    result = executor.execute(query, events=[])

    assert result.success == True
    assert len(result.events) == 0

    print("✓ test_empty_events passed")


def test_unknown_query_type():
    """Test handling unknown query type."""
    query = ParsedQuery()
    query.query_type = 'unknown'

    executor = QueryExecutor()
    result = executor.execute(query, events=[])

    assert result.success == False
    assert 'error' in result.metadata

    print("✓ test_unknown_query_type passed")


def test_query_result_repr():
    """Test QueryResult string representation."""
    result = QueryResult('trace')
    result.success = True
    result.events = [MockEvent(), MockEvent()]

    repr_str = repr(result)
    assert 'trace' in repr_str
    assert 'success=True' in repr_str
    assert 'events=2' in repr_str

    print("✓ test_query_result_repr passed")


def test_no_events_or_file_path():
    """Test error when neither events nor file_path provided."""
    query = ParsedQuery()
    query.query_type = 'trace'

    executor = QueryExecutor()
    result = executor.execute(query)

    assert result.success == False
    assert 'error' in result.metadata

    print("✓ test_no_events_or_file_path passed")


def test_audit_query_grouping():
    """Test audit query groups events by actor."""
    events = [
        MockEvent(actor='admin', resource='secrets', resource_name='token1'),
        MockEvent(actor='admin', resource='secrets', resource_name='token2'),
        MockEvent(actor='developer', resource='secrets', resource_name='token3'),
    ]

    query = ParsedQuery()
    query.query_type = 'audit'
    query.resource = 'secrets'

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    actor_events = result.metadata['actor_events']
    assert len(actor_events['admin']) == 2
    assert len(actor_events['developer']) == 1

    print("✓ test_audit_query_grouping passed")


def test_timeline_empty_result():
    """Test timeline query with no matching events."""
    events = [
        MockEvent(resource='pods'),
    ]

    query = ParsedQuery()
    query.query_type = 'timeline'
    query.resource = 'secrets'  # No secrets in events

    executor = QueryExecutor()
    result = executor.execute(query, events=events)

    assert result.success == True
    assert len(result.events) == 0
    assert 'last_access' not in result.metadata

    print("✓ test_timeline_empty_result passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning QueryExecutor tests...\n")

    test_execute_trace_query()
    test_execute_audit_query()
    test_execute_verify_query_yes()
    test_execute_verify_query_no()
    test_execute_detect_query()
    test_execute_timeline_query()
    test_query_with_timeframe()
    test_query_with_external_modifier()
    test_integration_with_query_parser()
    test_empty_events()
    test_unknown_query_type()
    test_query_result_repr()
    test_no_events_or_file_path()
    test_audit_query_grouping()
    test_timeline_empty_result()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
