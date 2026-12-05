#!/usr/bin/env python3
"""
Behavioral Analyzer for distinguishing legitimate operator patterns from attacks.

Analyzes temporal patterns, verb distributions, and post-burst behavior to classify
actor activity as reconciliation loops, install phases, or malicious activity.
"""

import statistics
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timedelta
from collections import Counter, defaultdict


class ActorBehavior:
    """Represents analyzed behavior pattern for an actor."""

    def __init__(self):
        self.pattern: str = 'unknown'
        self.legitimate: bool = False
        self.confidence: float = 0.0
        self.reason: str = ''
        self.suppress: bool = False
        self.severity_boost: Optional[str] = None
        self.metadata: Dict[str, Any] = {}


class BehaviorAnalyzer:
    """Analyzes actor behavior patterns from audit events."""

    # Thresholds for pattern detection
    BURST_THRESHOLD = 10  # events in 60 seconds = burst
    BURST_WINDOW = 60  # seconds
    RECONCILIATION_VARIANCE_MAX = 0.3  # 30% interval variance
    INSTALL_CONTINUATION_MIN = 0.6  # Must continue 60% of remaining log window

    def __init__(self):
        """Initialize behavior analyzer."""
        self.actor_behaviors = {}

    def analyze_actor(self, actor: str, events: List[Any],
                     log_start: datetime, log_end: datetime) -> ActorBehavior:
        """
        Analyze complete behavior pattern for an actor.

        Args:
            actor: Actor name
            events: All events for this actor
            log_start: Start of log window
            log_end: End of log window

        Returns:
            ActorBehavior object with classification
        """
        if not events:
            behavior = ActorBehavior()
            behavior.pattern = 'no_activity'
            return behavior

        # Sort events by timestamp
        sorted_events = sorted(events, key=lambda e: e.timestamp)

        # 1. Check for reconciliation loop (most common)
        if self._is_reconciliation_loop(sorted_events):
            behavior = ActorBehavior()
            behavior.pattern = 'reconciliation_loop'
            behavior.legitimate = True
            behavior.suppress = True
            behavior.confidence = 0.95
            behavior.reason = 'Continuous periodic GET/UPDATE pattern throughout log window'
            behavior.metadata = self._get_reconciliation_metadata(sorted_events)
            return behavior

        # 2. Check for bursts
        bursts = self._detect_bursts(sorted_events)

        if bursts:
            # Analyze each burst
            for burst in bursts:
                burst_behavior = self._analyze_burst(
                    burst, sorted_events, log_start, log_end
                )
                if burst_behavior.pattern != 'unknown':
                    return burst_behavior

        # 3. Check for garbage collection pattern
        if self._is_garbage_collection(sorted_events):
            behavior = ActorBehavior()
            behavior.pattern = 'garbage_collection'
            behavior.legitimate = True
            behavior.suppress = True
            behavior.confidence = 0.90
            behavior.reason = 'Periodic DELETE pattern (garbage collection)'
            return behavior

        # 4. Unknown pattern - potentially suspicious
        behavior = ActorBehavior()
        behavior.pattern = 'unknown'
        behavior.legitimate = False
        behavior.confidence = 0.5
        behavior.reason = 'Activity does not match known legitimate patterns'
        return behavior

    def _is_reconciliation_loop(self, events: List[Any]) -> bool:
        """
        Detect periodic reconciliation loop pattern.

        Characteristics:
        - Regular intervals between events
        - Same resources accessed repeatedly
        - Primarily GET, WATCH, UPDATE verbs
        - Continuous throughout log window
        """
        if len(events) < 10:
            return False

        # Calculate intervals between consecutive events
        intervals = []
        for i in range(1, min(len(events), 100)):  # Sample first 100
            if events[i].timestamp and events[i-1].timestamp:
                delta = (events[i].timestamp - events[i-1].timestamp).total_seconds()
                if delta > 0:  # Skip duplicates
                    intervals.append(delta)

        if len(intervals) < 5:
            return False

        # Check interval consistency (coefficient of variation)
        avg_interval = statistics.mean(intervals)
        if avg_interval == 0:
            return False

        stdev = statistics.stdev(intervals) if len(intervals) > 1 else 0
        variance = stdev / avg_interval

        # Consistent intervals (< 30% variance)
        if variance > self.RECONCILIATION_VARIANCE_MAX:
            return False

        # Check verb distribution (should be mostly reads/updates)
        verb_counts = Counter(e.verb for e in events)
        total = sum(verb_counts.values())

        read_update_verbs = {'get', 'list', 'watch', 'update', 'patch'}
        read_update_count = sum(verb_counts.get(v, 0) for v in read_update_verbs)

        if read_update_count / total < 0.7:  # 70% reads/updates
            return False

        # Check resource consistency (same resources)
        resources = set(e.resource for e in events)
        if len(resources) > 5:  # Too many different resources
            return False

        return True

    def _get_reconciliation_metadata(self, events: List[Any]) -> Dict[str, Any]:
        """Extract metadata about reconciliation pattern."""
        intervals = []
        for i in range(1, min(len(events), 50)):
            if events[i].timestamp and events[i-1].timestamp:
                delta = (events[i].timestamp - events[i-1].timestamp).total_seconds()
                if delta > 0:
                    intervals.append(delta)

        avg_interval = statistics.mean(intervals) if intervals else 0
        resources = Counter(e.resource for e in events)
        verbs = Counter(e.verb for e in events)

        return {
            'avg_interval_seconds': int(avg_interval),
            'primary_resources': resources.most_common(3),
            'primary_verbs': verbs.most_common(3),
            'event_count': len(events)
        }

    def _detect_bursts(self, events: List[Any]) -> List[Dict[str, Any]]:
        """
        Detect burst patterns in event stream.

        Returns:
            List of burst dictionaries with events and metadata
        """
        bursts = []
        i = 0

        while i < len(events):
            # Check if next N events within burst window
            window_end = events[i].timestamp + timedelta(seconds=self.BURST_WINDOW)
            burst_events = []

            j = i
            while j < len(events) and events[j].timestamp <= window_end:
                burst_events.append(events[j])
                j += 1

            if len(burst_events) >= self.BURST_THRESHOLD:
                bursts.append({
                    'start_time': events[i].timestamp,
                    'end_time': burst_events[-1].timestamp,
                    'events': burst_events,
                    'count': len(burst_events)
                })
                i = j  # Skip past this burst
            else:
                i += 1

        return bursts

    def _analyze_burst(self, burst: Dict[str, Any], all_events: List[Any],
                      log_start: datetime, log_end: datetime) -> ActorBehavior:
        """
        Analyze a burst to classify it.

        Args:
            burst: Burst dictionary from _detect_bursts
            all_events: All events for this actor
            log_start: Start of log window
            log_end: End of log window

        Returns:
            ActorBehavior classification
        """
        burst_events = burst['events']
        burst_end = burst['end_time']

        # Analyze verb distribution
        verb_counts = Counter(e.verb for e in burst_events)
        total = len(burst_events)

        create_pct = verb_counts.get('create', 0) / total
        read_pct = (verb_counts.get('get', 0) + verb_counts.get('list', 0)) / total
        update_pct = (verb_counts.get('update', 0) + verb_counts.get('patch', 0)) / total
        delete_pct = verb_counts.get('delete', 0) / total

        # Analyze response codes
        response_counts = Counter(e.response_code for e in burst_events)
        forbidden_pct = response_counts.get(403, 0) / total

        # Get post-burst events
        post_burst_events = [e for e in all_events if e.timestamp > burst_end]

        # Pattern 1: Heavy CREATEs
        if create_pct > 0.5:
            # Check if followed by reconciliation
            if self._has_reconciliation_continuation(post_burst_events, burst_end, log_end):
                behavior = ActorBehavior()
                behavior.pattern = 'operator_install'
                behavior.legitimate = True
                behavior.suppress = True
                behavior.confidence = 0.90
                behavior.reason = 'Install burst (CREATEs) followed by continuous reconciliation'
                behavior.metadata = {
                    'burst_time': burst['start_time'],
                    'create_count': verb_counts.get('create', 0),
                    'resources_created': len(set(e.resource for e in burst_events if e.verb == 'create'))
                }
                return behavior
            else:
                # CREATEs without reconciliation = suspicious
                behavior = ActorBehavior()
                behavior.pattern = 'privilege_escalation'
                behavior.legitimate = False
                behavior.confidence = 0.85
                behavior.reason = 'Burst of CREATEs without continuous reconciliation (possible persistence)'
                behavior.severity_boost = 'CRITICAL'
                behavior.metadata = {
                    'burst_time': burst['start_time'],
                    'created_resources': [f"{e.resource}/{e.resource_name}" for e in burst_events if e.verb == 'create']
                }
                return behavior

        # Pattern 2: Heavy reads with 403s (reconnaissance)
        if read_pct > 0.6 and forbidden_pct > 0.5:
            behavior = ActorBehavior()
            behavior.pattern = 'reconnaissance'
            behavior.legitimate = False
            behavior.confidence = 0.90
            behavior.reason = 'Burst of failed permission checks (403s) - reconnaissance activity'
            behavior.severity_boost = 'HIGH'
            behavior.metadata = {
                'burst_time': burst['start_time'],
                'forbidden_count': response_counts.get(403, 0),
                'resources_probed': list(set(e.resource for e in burst_events))
            }
            return behavior

        # Pattern 3: Heavy reads with 200s (possible exfiltration)
        if read_pct > 0.7:
            # Check if it's secret access
            secret_events = [e for e in burst_events if 'secret' in e.resource.lower()]
            if len(secret_events) > 5:
                # Check if followed by silence
                if not self._has_reconciliation_continuation(post_burst_events, burst_end, log_end):
                    behavior = ActorBehavior()
                    behavior.pattern = 'secret_exfiltration'
                    behavior.legitimate = False
                    behavior.confidence = 0.85
                    behavior.reason = 'Burst of secret access without continuous pattern (possible exfiltration)'
                    behavior.severity_boost = 'CRITICAL'
                    behavior.metadata = {
                        'burst_time': burst['start_time'],
                        'secret_count': len(secret_events),
                        'secrets_accessed': [e.resource_name for e in secret_events if e.resource_name]
                    }
                    return behavior

        # Pattern 4: Heavy DELETEs (garbage collection)
        if delete_pct > 0.5:
            behavior = ActorBehavior()
            behavior.pattern = 'garbage_collection'
            behavior.legitimate = True
            behavior.suppress = True
            behavior.confidence = 0.85
            behavior.reason = 'Burst of DELETEs (garbage collection)'
            return behavior

        # Unknown burst pattern
        behavior = ActorBehavior()
        behavior.pattern = 'unknown_burst'
        behavior.legitimate = False
        behavior.confidence = 0.6
        behavior.reason = 'Burst activity with unclear pattern'
        return behavior

    def _has_reconciliation_continuation(self, post_burst_events: List[Any],
                                        burst_end: datetime, log_end: datetime) -> bool:
        """
        Check if burst is followed by continuous reconciliation pattern.

        Args:
            post_burst_events: Events after the burst
            burst_end: When burst ended
            log_end: End of log window

        Returns:
            True if reconciliation continues to log end
        """
        if not post_burst_events:
            return False

        remaining_window = (log_end - burst_end).total_seconds()
        if remaining_window < 300:  # Less than 5 minutes remaining
            # Too short to judge - give benefit of doubt if logs end soon
            return len(post_burst_events) > 0

        # Check if activity continues to near end of log window
        last_event = max(post_burst_events, key=lambda e: e.timestamp)
        time_to_last_event = (last_event.timestamp - burst_end).total_seconds()

        # Activity should continue for at least 60% of remaining window
        if time_to_last_event / remaining_window < self.INSTALL_CONTINUATION_MIN:
            return False

        # Check if it looks like reconciliation (periodic pattern)
        return self._is_reconciliation_loop(post_burst_events[:50])  # Sample

    def _is_garbage_collection(self, events: List[Any]) -> bool:
        """Detect garbage collection pattern (periodic DELETEs)."""
        if len(events) < 5:
            return False

        delete_events = [e for e in events if e.verb == 'delete']
        if len(delete_events) / len(events) < 0.5:
            return False

        # Check if periodic
        if len(delete_events) < 3:
            return False

        intervals = []
        for i in range(1, min(len(delete_events), 20)):
            if delete_events[i].timestamp and delete_events[i-1].timestamp:
                delta = (delete_events[i].timestamp - delete_events[i-1].timestamp).total_seconds()
                if delta > 0:
                    intervals.append(delta)

        if not intervals:
            return False

        # Check consistency
        avg = statistics.mean(intervals)
        if avg == 0:
            return False

        stdev = statistics.stdev(intervals) if len(intervals) > 1 else 0
        variance = stdev / avg

        # Garbage collection is periodic (1-5 minute intervals typical)
        return variance < 0.4 and 60 <= avg <= 600


def main():
    """CLI entry point for testing."""
    print("Behavior Analyzer - distinguishes legitimate patterns from attacks")
    print("\nPatterns detected:")
    print("- Reconciliation loops (periodic GET/UPDATE)")
    print("- Operator install (CREATE burst → reconciliation)")
    print("- Garbage collection (periodic DELETEs)")
    print("- Reconnaissance (burst of 403s)")
    print("- Privilege escalation (CREATEs without reconciliation)")
    print("- Secret exfiltration (secret burst without continuation)")


if __name__ == '__main__':
    main()
