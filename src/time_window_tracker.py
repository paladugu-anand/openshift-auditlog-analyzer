#!/usr/bin/env python3
"""
Time Window Tracker for detecting velocity anomalies in audit events.

Groups events by time windows and detects rate-based patterns.
"""

from typing import List, Dict, Any, Optional, Generator
from datetime import datetime, timedelta
from collections import defaultdict


class Burst:
    """Represents a detected burst of events."""

    def __init__(self, actor: str, resource: Optional[str] = None):
        """
        Initialize burst.

        Args:
            actor: Actor causing the burst
            resource: Optional resource type being accessed
        """
        self.actor = actor
        self.resource = resource
        self.count = 0
        self.threshold = 0
        self.window_start: Optional[datetime] = None
        self.window_end: Optional[datetime] = None
        self.events: List[Any] = []

    def __repr__(self):
        """String representation for debugging."""
        return (f"Burst(actor={self.actor}, resource={self.resource}, "
                f"count={self.count}, threshold={self.threshold})")


class TimeWindowTracker:
    """Tracker for time-windowed event analysis."""

    def __init__(self, window_seconds: int):
        """
        Initialize time window tracker.

        Args:
            window_seconds: Size of time window in seconds
        """
        self.window_seconds = window_seconds
        self.window_delta = timedelta(seconds=window_seconds)

    def group_by_window(self, events: List[Any]) -> Dict[datetime, List[Any]]:
        """
        Group events by time windows.

        Args:
            events: List of Event objects with timestamp attribute

        Returns:
            Dictionary mapping window_start -> list of events in that window
        """
        windows = defaultdict(list)

        for event in events:
            if not event.timestamp:
                continue

            # Calculate window start (round down to window boundary)
            window_start = self._get_window_start(event.timestamp)
            windows[window_start].append(event)

        return dict(windows)

    def count_per_actor(self, events: List[Any]) -> Dict[str, Dict[datetime, int]]:
        """
        Count events per actor per time window.

        Args:
            events: List of Event objects

        Returns:
            Dictionary mapping actor -> window_start -> count
        """
        actor_windows = defaultdict(lambda: defaultdict(int))

        for event in events:
            if not event.timestamp:
                continue

            window_start = self._get_window_start(event.timestamp)
            actor_windows[event.actor][window_start] += 1

        # Convert to regular dicts
        return {actor: dict(windows) for actor, windows in actor_windows.items()}

    def count_per_actor_resource(self, events: List[Any]) -> Dict[tuple, Dict[datetime, int]]:
        """
        Count events per (actor, resource) pair per time window.

        Args:
            events: List of Event objects

        Returns:
            Dictionary mapping (actor, resource) -> window_start -> count
        """
        actor_resource_windows = defaultdict(lambda: defaultdict(int))

        for event in events:
            if not event.timestamp:
                continue

            window_start = self._get_window_start(event.timestamp)
            key = (event.actor, event.resource)
            actor_resource_windows[key][window_start] += 1

        # Convert to regular dicts
        return {key: dict(windows) for key, windows in actor_resource_windows.items()}

    def detect_bursts(self, events: List[Any], threshold: int,
                     resource_filter: Optional[str] = None) -> List[Burst]:
        """
        Detect bursts where event count exceeds threshold in any window.

        Args:
            events: List of Event objects
            threshold: Minimum events to trigger burst detection
            resource_filter: Optional resource type to filter on

        Returns:
            List of Burst objects
        """
        bursts = []

        # Filter events if resource specified
        filtered_events = events
        if resource_filter:
            filtered_events = [e for e in events if e.resource == resource_filter]

        # Group by actor and window
        if resource_filter:
            # Track per actor-resource pair
            actor_resource_counts = self.count_per_actor_resource(filtered_events)

            for (actor, resource), windows in actor_resource_counts.items():
                for window_start, count in windows.items():
                    if count >= threshold:
                        # Create burst
                        burst = Burst(actor=actor, resource=resource)
                        burst.count = count
                        burst.threshold = threshold
                        burst.window_start = window_start
                        burst.window_end = window_start + self.window_delta

                        # Collect events in this window
                        burst.events = [
                            e for e in filtered_events
                            if e.actor == actor
                            and e.resource == resource
                            and e.timestamp >= window_start
                            and e.timestamp < burst.window_end
                        ]

                        bursts.append(burst)
        else:
            # Track per actor only
            actor_counts = self.count_per_actor(filtered_events)

            for actor, windows in actor_counts.items():
                for window_start, count in windows.items():
                    if count >= threshold:
                        # Create burst
                        burst = Burst(actor=actor)
                        burst.count = count
                        burst.threshold = threshold
                        burst.window_start = window_start
                        burst.window_end = window_start + self.window_delta

                        # Collect events in this window
                        burst.events = [
                            e for e in filtered_events
                            if e.actor == actor
                            and e.timestamp >= window_start
                            and e.timestamp < burst.window_end
                        ]

                        bursts.append(burst)

        # Sort by count descending
        bursts.sort(key=lambda b: b.count, reverse=True)

        return bursts

    def _get_window_start(self, timestamp: datetime) -> datetime:
        """
        Calculate window start time for a given timestamp.

        Rounds down to the nearest window boundary.

        Args:
            timestamp: Event timestamp

        Returns:
            Window start datetime
        """
        # Get total seconds since epoch
        epoch = datetime(1970, 1, 1)
        total_seconds = (timestamp - epoch).total_seconds()

        # Round down to window boundary
        window_number = int(total_seconds // self.window_seconds)
        window_start_seconds = window_number * self.window_seconds

        return epoch + timedelta(seconds=window_start_seconds)


def main():
    """CLI entry point for testing."""
    import sys

    print("TimeWindowTracker - groups events by time windows for velocity analysis")
    print("\nExample:")
    print("  tracker = TimeWindowTracker(300)  # 5-minute windows")
    print("  bursts = tracker.detect_bursts(events, threshold=10)")
    print("  for burst in bursts:")
    print("      print(f'{burst.actor}: {burst.count} events in 5 minutes')")


if __name__ == '__main__':
    main()
