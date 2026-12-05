#!/usr/bin/env python3
"""
Lightweight Behavioral Metrics for tracking actor patterns during streaming.

Collects minimal data during first pass to avoid storing all events.
"""

from collections import Counter, deque
from datetime import datetime, timedelta
from typing import Optional


class BehaviorMetrics:
    """Lightweight metrics tracked during streaming (not full events)."""

    def __init__(self):
        # Timestamps
        self.first_seen: Optional[datetime] = None
        self.last_seen: Optional[datetime] = None

        # Verb distribution
        self.verb_counts = Counter()

        # Response code distribution
        self.response_counts = Counter()

        # Resource diversity
        self.unique_resources = set()

        # Recent event timestamps (for interval calculation)
        # Only keep last 100 timestamps, not full events
        self.recent_timestamps = deque(maxlen=100)

        # Burst detection
        self.burst_count = 0  # Number of bursts detected
        self.last_burst_time: Optional[datetime] = None

        # Event count
        self.total_events = 0

    def add_event(self, event):
        """Update metrics from event (without storing full event)."""
        self.total_events += 1

        # Track time boundaries
        if event.timestamp:
            if self.first_seen is None or event.timestamp < self.first_seen:
                self.first_seen = event.timestamp
            if self.last_seen is None or event.timestamp > self.last_seen:
                self.last_seen = event.timestamp

            self.recent_timestamps.append(event.timestamp)

        # Track verb distribution
        if hasattr(event, 'verb'):
            self.verb_counts[event.verb] += 1

        # Track response codes
        if hasattr(event, 'response_code'):
            self.response_counts[event.response_code] += 1

        # Track resource diversity
        if hasattr(event, 'resource'):
            self.unique_resources.add(event.resource)

    def has_periodic_pattern(self) -> bool:
        """Quick check if events show periodic pattern."""
        if len(self.recent_timestamps) < 10:
            return False

        # Calculate intervals
        intervals = []
        for i in range(1, min(len(self.recent_timestamps), 50)):
            delta = (self.recent_timestamps[i] - self.recent_timestamps[i-1]).total_seconds()
            if delta > 0:
                intervals.append(delta)

        if len(intervals) < 5:
            return False

        # Check consistency
        import statistics
        avg = statistics.mean(intervals)
        if avg == 0:
            return False

        stdev = statistics.stdev(intervals) if len(intervals) > 1 else 0
        variance = stdev / avg

        # Periodic if variance < 40%
        return variance < 0.4

    def get_activity_duration(self) -> float:
        """Get duration of activity in seconds."""
        if not self.first_seen or not self.last_seen:
            return 0
        return (self.last_seen - self.first_seen).total_seconds()

    def get_create_ratio(self) -> float:
        """Get ratio of CREATE verbs."""
        if self.total_events == 0:
            return 0
        return self.verb_counts.get('create', 0) / self.total_events

    def get_read_ratio(self) -> float:
        """Get ratio of read verbs (GET/LIST/WATCH)."""
        if self.total_events == 0:
            return 0
        read_count = (self.verb_counts.get('get', 0) +
                     self.verb_counts.get('list', 0) +
                     self.verb_counts.get('watch', 0))
        return read_count / self.total_events

    def get_forbidden_ratio(self) -> float:
        """Get ratio of 403 responses."""
        if self.total_events == 0:
            return 0
        return self.response_counts.get(403, 0) / self.total_events

    def needs_detailed_analysis(self) -> bool:
        """
        Determine if this actor needs full behavioral analysis.

        Returns True if:
        - Has enough events to analyze (>50)
        - Shows patterns that might be legitimate (periodic or low diversity)

        Returns False if:
        - Too few events
        - Clearly malicious (high 403s, high diversity)
        """
        # Too few events - no need for detailed analysis
        if self.total_events < 50:
            return False

        # High forbidden ratio = likely reconnaissance, no need for analysis
        if self.get_forbidden_ratio() > 0.7:
            return False

        # High resource diversity = likely attack, no need for analysis
        if len(self.unique_resources) > 20:
            return False

        # Periodic pattern or low diversity = might be legitimate operator
        # Need detailed analysis to confirm
        if self.has_periodic_pattern() or len(self.unique_resources) <= 5:
            return True

        # Default: skip detailed analysis
        return False
