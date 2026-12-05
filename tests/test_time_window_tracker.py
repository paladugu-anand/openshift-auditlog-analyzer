#!/usr/bin/env python3
"""
Unit tests for TimeWindowTracker.
"""

import sys
import os
from datetime import datetime, timedelta

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from time_window_tracker import TimeWindowTracker, Burst


class MockEvent:
    """Mock event for testing."""
    def __init__(self, actor='admin', resource='pods', timestamp=None):
        self.actor = actor
        self.resource = resource
        self.timestamp = timestamp or datetime(2026, 12, 4, 14, 0, 0)
        self.verb = 'get'
        self.response_code = 200


def test_group_by_window():
    """Test grouping events by time windows."""
    # Create events spanning 2 windows (5-minute windows)
    base_time = datetime(2026, 12, 4, 14, 0, 0)
    events = [
        MockEvent(timestamp=base_time),                          # Window 1
        MockEvent(timestamp=base_time + timedelta(minutes=2)),   # Window 1
        MockEvent(timestamp=base_time + timedelta(minutes=6)),   # Window 2
        MockEvent(timestamp=base_time + timedelta(minutes=8)),   # Window 2
    ]

    tracker = TimeWindowTracker(300)  # 5-minute windows
    windows = tracker.group_by_window(events)

    assert len(windows) == 2
    # Each window should have 2 events
    for window_start, window_events in windows.items():
        assert len(window_events) == 2

    print("✓ test_group_by_window passed")


def test_count_per_actor():
    """Test counting events per actor per window."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)
    events = [
        MockEvent(actor='admin', timestamp=base_time),
        MockEvent(actor='admin', timestamp=base_time + timedelta(seconds=30)),
        MockEvent(actor='developer', timestamp=base_time + timedelta(seconds=60)),
        MockEvent(actor='admin', timestamp=base_time + timedelta(minutes=6)),  # Different window
    ]

    tracker = TimeWindowTracker(300)  # 5-minute windows
    counts = tracker.count_per_actor(events)

    assert 'admin' in counts
    assert 'developer' in counts

    # Admin should have events in 2 windows
    assert len(counts['admin']) == 2
    # Developer should have events in 1 window
    assert len(counts['developer']) == 1

    print("✓ test_count_per_actor passed")


def test_count_per_actor_resource():
    """Test counting events per actor-resource pair."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)
    events = [
        MockEvent(actor='admin', resource='secrets', timestamp=base_time),
        MockEvent(actor='admin', resource='secrets', timestamp=base_time + timedelta(seconds=30)),
        MockEvent(actor='admin', resource='pods', timestamp=base_time + timedelta(seconds=60)),
        MockEvent(actor='developer', resource='secrets', timestamp=base_time + timedelta(seconds=90)),
    ]

    tracker = TimeWindowTracker(300)
    counts = tracker.count_per_actor_resource(events)

    assert ('admin', 'secrets') in counts
    assert ('admin', 'pods') in counts
    assert ('developer', 'secrets') in counts

    # Admin accessed secrets twice in the same window
    admin_secrets_windows = counts[('admin', 'secrets')]
    assert any(count == 2 for count in admin_secrets_windows.values())

    print("✓ test_count_per_actor_resource passed")


def test_detect_bursts_above_threshold():
    """Test detecting bursts above threshold."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create 15 events from same actor in same window
    events = [
        MockEvent(actor='scanner', timestamp=base_time + timedelta(seconds=i*10))
        for i in range(15)
    ]

    tracker = TimeWindowTracker(300)  # 5-minute windows
    bursts = tracker.detect_bursts(events, threshold=10)

    assert len(bursts) == 1
    assert bursts[0].actor == 'scanner'
    assert bursts[0].count == 15
    assert bursts[0].threshold == 10

    print("✓ test_detect_bursts_above_threshold passed")


def test_detect_bursts_below_threshold():
    """Test that bursts below threshold are not detected."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create only 5 events (below threshold of 10)
    events = [
        MockEvent(actor='admin', timestamp=base_time + timedelta(seconds=i*10))
        for i in range(5)
    ]

    tracker = TimeWindowTracker(300)
    bursts = tracker.detect_bursts(events, threshold=10)

    assert len(bursts) == 0

    print("✓ test_detect_bursts_below_threshold passed")


def test_detect_bursts_resource_filter():
    """Test detecting bursts for specific resource."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    # Create events for different resources
    events = []
    # 15 secret accesses
    for i in range(15):
        events.append(MockEvent(actor='scanner', resource='secrets',
                               timestamp=base_time + timedelta(seconds=i*10)))
    # 5 pod accesses
    for i in range(5):
        events.append(MockEvent(actor='scanner', resource='pods',
                               timestamp=base_time + timedelta(seconds=i*10)))

    tracker = TimeWindowTracker(300)

    # Detect bursts for secrets only
    bursts = tracker.detect_bursts(events, threshold=10, resource_filter='secrets')

    assert len(bursts) == 1
    assert bursts[0].resource == 'secrets'
    assert bursts[0].count == 15

    print("✓ test_detect_bursts_resource_filter passed")


def test_detect_bursts_multiple_actors():
    """Test detecting bursts from multiple actors."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    events = []
    # Actor 1: 15 events
    for i in range(15):
        events.append(MockEvent(actor='scanner1', timestamp=base_time + timedelta(seconds=i*10)))
    # Actor 2: 12 events
    for i in range(12):
        events.append(MockEvent(actor='scanner2', timestamp=base_time + timedelta(seconds=i*10)))
    # Actor 3: 5 events (below threshold)
    for i in range(5):
        events.append(MockEvent(actor='normal-user', timestamp=base_time + timedelta(seconds=i*10)))

    tracker = TimeWindowTracker(300)
    bursts = tracker.detect_bursts(events, threshold=10)

    assert len(bursts) == 2
    # Should be sorted by count descending
    assert bursts[0].count == 15
    assert bursts[1].count == 12

    print("✓ test_detect_bursts_multiple_actors passed")


def test_detect_bursts_multiple_windows():
    """Test detecting bursts across multiple windows."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)

    events = []
    # Window 1: 15 events (burst)
    for i in range(15):
        events.append(MockEvent(actor='scanner', timestamp=base_time + timedelta(seconds=i*10)))
    # Window 2 (6 minutes later): 12 events (burst)
    for i in range(12):
        events.append(MockEvent(actor='scanner',
                               timestamp=base_time + timedelta(minutes=6, seconds=i*10)))

    tracker = TimeWindowTracker(300)  # 5-minute windows
    bursts = tracker.detect_bursts(events, threshold=10)

    # Should detect 2 bursts (one per window)
    assert len(bursts) == 2

    print("✓ test_detect_bursts_multiple_windows passed")


def test_window_boundary_calculation():
    """Test window start calculation."""
    tracker = TimeWindowTracker(300)  # 5-minute windows

    # Test various timestamps get rounded to correct window start
    test_cases = [
        (datetime(2026, 12, 4, 14, 0, 0), datetime(2026, 12, 4, 14, 0, 0)),   # Exact boundary
        (datetime(2026, 12, 4, 14, 2, 30), datetime(2026, 12, 4, 14, 0, 0)),  # Mid-window
        (datetime(2026, 12, 4, 14, 4, 59), datetime(2026, 12, 4, 14, 0, 0)),  # End of window
        (datetime(2026, 12, 4, 14, 5, 0), datetime(2026, 12, 4, 14, 5, 0)),   # Next window start
    ]

    for timestamp, expected_start in test_cases:
        window_start = tracker._get_window_start(timestamp)
        assert window_start == expected_start

    print("✓ test_window_boundary_calculation passed")


def test_burst_object():
    """Test Burst object creation and representation."""
    burst = Burst(actor='scanner', resource='secrets')
    burst.count = 15
    burst.threshold = 10

    repr_str = repr(burst)
    assert 'scanner' in repr_str
    assert 'secrets' in repr_str
    assert '15' in repr_str

    print("✓ test_burst_object passed")


def test_empty_events():
    """Test handling empty event list."""
    tracker = TimeWindowTracker(300)

    windows = tracker.group_by_window([])
    assert len(windows) == 0

    counts = tracker.count_per_actor([])
    assert len(counts) == 0

    bursts = tracker.detect_bursts([], threshold=10)
    assert len(bursts) == 0

    print("✓ test_empty_events passed")


def test_events_without_timestamp():
    """Test handling events with None timestamp."""
    # Create event manually without timestamp
    event_no_ts = MockEvent()
    event_no_ts.timestamp = None  # Explicitly set to None after creation

    events = [
        event_no_ts,
        MockEvent(timestamp=datetime(2026, 12, 4, 14, 0, 0)),
    ]

    tracker = TimeWindowTracker(300)
    windows = tracker.group_by_window(events)

    # Should only group the event with valid timestamp
    assert sum(len(window_events) for window_events in windows.values()) == 1

    print("✓ test_events_without_timestamp passed")


def test_different_window_sizes():
    """Test tracker with different window sizes."""
    base_time = datetime(2026, 12, 4, 14, 0, 0)
    events = [
        MockEvent(timestamp=base_time),
        MockEvent(timestamp=base_time + timedelta(seconds=30)),
        MockEvent(timestamp=base_time + timedelta(seconds=90)),
    ]

    # 60-second windows
    tracker_60 = TimeWindowTracker(60)
    windows_60 = tracker_60.group_by_window(events)
    assert len(windows_60) == 2  # Events at 0s and 30s in one window, 90s in another

    # 300-second windows
    tracker_300 = TimeWindowTracker(300)
    windows_300 = tracker_300.group_by_window(events)
    assert len(windows_300) == 1  # All events in same window

    print("✓ test_different_window_sizes passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning TimeWindowTracker tests...\n")

    test_group_by_window()
    test_count_per_actor()
    test_count_per_actor_resource()
    test_detect_bursts_above_threshold()
    test_detect_bursts_below_threshold()
    test_detect_bursts_resource_filter()
    test_detect_bursts_multiple_actors()
    test_detect_bursts_multiple_windows()
    test_window_boundary_calculation()
    test_burst_object()
    test_empty_events()
    test_events_without_timestamp()
    test_different_window_sizes()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
