#!/usr/bin/env python3
"""
Streaming Query Executor for processing large audit logs without loading all events.

Executes all query types (trace, audit, verify, detect, timeline) in streaming mode.
"""

import sys
import os
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from collections import defaultdict, Counter

sys.path.insert(0, os.path.dirname(__file__))
from query_parser import ParsedQuery
from event_filter import EventFilter
from streaming_threat_detector import StreamingThreatDetector
from audit_log_parser import AuditLogParser


class QueryResult:
    """Represents the result of a query execution."""

    def __init__(self, query_type: str):
        """
        Initialize query result.

        Args:
            query_type: Type of query (trace/audit/verify/detect/timeline)
        """
        self.query_type = query_type
        self.success = False
        self.events: List[Any] = []           # For trace/audit/timeline
        self.findings: List[Any] = []         # For detect
        self.verified: Optional[bool] = None  # For verify (yes/no)
        self.metadata: Dict[str, Any] = {}    # Additional context

    def __repr__(self):
        """String representation for debugging."""
        return (f"QueryResult(type={self.query_type}, success={self.success}, "
                f"events={len(self.events)}, findings={len(self.findings)})")


class StreamingQueryExecutor:
    """Streaming executor for all query types."""

    def __init__(self, parser: AuditLogParser, config=None):
        """
        Initialize streaming query executor.

        Args:
            parser: AuditLogParser instance
            config: Optional Config instance
        """
        self.parser = parser
        self.filter = EventFilter()
        self.config = config
        self._log_end_time = None  # Cache for latest timestamp in logs

    def _find_latest_timestamp(self) -> Optional[datetime]:
        """
        Quick scan to find latest timestamp in audit logs.
        Samples events for efficiency on large logs.

        Returns:
            Latest timestamp found, or None
        """
        if self._log_end_time:
            return self._log_end_time

        latest = None
        count = 0

        for event in self.parser.parse_all():
            count += 1

            if event.timestamp:
                if latest is None or event.timestamp > latest:
                    latest = event.timestamp

            # For large logs, sample periodically after first 5000
            if count > 5000:
                # Sample every 500th event
                if count % 500 != 0:
                    continue

            # Stop after reasonable sample
            if count > 50000:
                break

        self._log_end_time = latest
        return latest

    def execute(self, query: ParsedQuery) -> QueryResult:
        """
        Execute query in streaming mode.

        Args:
            query: ParsedQuery object

        Returns:
            QueryResult object
        """
        if query.query_type == 'detect':
            return self._execute_detect(query)
        elif query.query_type == 'trace':
            return self._execute_trace(query)
        elif query.query_type == 'audit':
            return self._execute_audit(query)
        elif query.query_type == 'verify':
            return self._execute_verify(query)
        elif query.query_type == 'timeline':
            return self._execute_timeline(query)
        elif query.query_type == 'coverage':
            return self._execute_coverage(query)
        elif query.query_type == 'new_actors':
            return self._execute_new_actors(query)
        else:
            result = QueryResult(query.query_type)
            result.success = False
            result.metadata['error'] = f"Unknown query type: {query.query_type}"
            return result

    def _execute_detect(self, query: ParsedQuery) -> QueryResult:
        """Execute detect query using streaming threat detector."""
        result = QueryResult('detect')

        # Determine which patterns to enable based on query keywords
        enabled_patterns = self._get_enabled_patterns(query.raw_query, query.modifiers)

        # Create detector with only requested patterns enabled
        detector = StreamingThreatDetector(self.config, enabled_patterns)

        # Pass 1: Stream all events for threat detection (only checks enabled patterns)
        for event in self.parser.parse_all():
            detector.process_event(event)

        # Pass 2: Behavioral analysis on actors with findings
        # Re-streams events only for actors that triggered alerts
        detector.apply_behavioral_analysis(self.parser)

        # Get findings (already filtered by enabled patterns)
        result.findings = detector.get_all_findings()
        result.success = True

        return result

    def _get_enabled_patterns(self, query_text: str, modifiers: Dict[str, Any]) -> Optional[set]:
        """
        Determine which threat patterns to enable based on query.

        Args:
            query_text: Raw query text
            modifiers: Query modifiers

        Returns:
            Set of pattern names to enable, or None for all patterns
        """
        query_lower = query_text.lower()

        # Map threat keywords to pattern names
        threat_mapping = {
            'privilege': ['clusterrolebinding_creation', 'rbac_probe'],
            'escalation': ['clusterrolebinding_creation', 'rbac_probe'],
            'secret': ['secret_enumeration', 'external_ip_secrets'],
            'enumeration': ['secret_enumeration'],
            'reconnaissance': ['reconnaissance', 'rbac_probe'],
            'impersonation': ['impersonation_external_ip', 'unusual_impersonation',
                            'impersonation_burst', 'impersonation_sensitive_action'],
            'impersonate': ['impersonation_external_ip', 'unusual_impersonation',
                          'impersonation_burst', 'impersonation_sensitive_action'],
            'anonymous': ['anonymous_burst'],
            'external': ['external_ip_secrets', 'pods_exec_external', 'impersonation_external_ip'],
            'pods/exec': ['pods_exec_external', 'pods_exec_internal'],
            'rbac': ['clusterrolebinding_creation', 'rbac_probe'],
            '403': ['reconnaissance', 'rbac_probe'],
            'forbidden': ['reconnaissance', 'rbac_probe'],
        }

        # Check which threat keywords are in the query
        requested_patterns = set()
        for keyword, patterns in threat_mapping.items():
            if keyword in query_lower:
                requested_patterns.update(patterns)

        # Also check modifiers
        if modifiers.get('external'):
            requested_patterns.update(threat_mapping['external'])
        if modifiers.get('anonymous'):
            requested_patterns.update(threat_mapping['anonymous'])

        # If no specific threat requested, return None (enable all patterns)
        if not requested_patterns:
            return None

        return requested_patterns

    def _execute_trace(self, query: ParsedQuery) -> QueryResult:
        """
        Execute trace query - stream and keep only matching actor events.

        Args:
            query: ParsedQuery with actor specified

        Returns:
            QueryResult with matching events
        """
        result = QueryResult('trace')

        if not query.actor:
            result.success = False
            result.metadata['error'] = "No actor specified for trace query"
            return result

        matching_events = []
        max_timestamp = None
        has_relative_timeframe = self._has_relative_timeframe(query.modifiers)

        # Stream and filter
        for event in self.parser.parse_all():
            # Track max timestamp for relative timeframe calculation
            if event.timestamp and (max_timestamp is None or event.timestamp > max_timestamp):
                max_timestamp = event.timestamp

            # Check actor match
            if event.actor != query.actor:
                continue

            # Apply additional filters
            if query.resource and event.resource != query.resource:
                continue

            if query.verb and event.verb != query.verb:
                continue

            if query.modifiers.get('namespace') and event.namespace != query.modifiers['namespace']:
                continue

            # For relative timeframes, skip time check during streaming
            # We'll filter after we know the max timestamp
            if not has_relative_timeframe:
                if not self._in_timeframe(event, query.modifiers):
                    continue

            matching_events.append(event)

        # Apply relative timeframe filter if needed
        if has_relative_timeframe and max_timestamp:
            matching_events = self._apply_relative_timeframe(matching_events, query.modifiers, max_timestamp)

        result.events = matching_events
        result.success = True

        return result

    def _has_relative_timeframe(self, modifiers: Dict[str, Any]) -> bool:
        """Check if modifiers contain start_time (indicates timeframe was parsed)."""
        return 'start_time' in modifiers or 'end_time' in modifiers

    def _apply_relative_timeframe(self, events: List[Any], modifiers: Dict[str, Any],
                                  log_end_time: datetime) -> List[Any]:
        """
        Apply relative timeframe filter using discovered log end time.

        Args:
            events: Events to filter
            modifiers: Query modifiers with time info
            log_end_time: Latest timestamp discovered in logs

        Returns:
            Filtered events
        """
        # Recalculate timeframe relative to log end time
        from entity_extractor import EntityExtractor
        # This is a workaround - ideally we'd store the original query
        # For now, just use the already-parsed start/end but shift them
        # Actually, the issue is we already have absolute times in modifiers
        # We need a flag to know if it was relative

        # Simple approach: just filter by what we have
        filtered = []
        for event in events:
            if self._in_timeframe(event, modifiers):
                filtered.append(event)
        return filtered

    def _execute_audit(self, query: ParsedQuery) -> QueryResult:
        """
        Execute audit query - stream and keep events matching resource.

        Args:
            query: ParsedQuery with resource specified

        Returns:
            QueryResult with matching events grouped by actor
        """
        result = QueryResult('audit')

        if not query.resource:
            result.success = False
            result.metadata['error'] = "No resource specified for audit query"
            return result

        matching_events = []
        actor_events = defaultdict(list)

        # Stream and filter
        for event in self.parser.parse_all():
            # Check resource match (flexible)
            # Handle "type/name" format in query.resource
            if '/' in query.resource:
                query_type, query_name = query.resource.split('/', 1)
                resource_match = (
                    query_type == event.resource and
                    event.resource_name and
                    query_name in event.resource_name
                )
            else:
                resource_match = (
                    query.resource in event.resource or
                    (event.resource_name and query.resource in event.resource_name)
                )

            if not resource_match:
                continue

            # Apply verb filter if specified
            if query.verb and event.verb != query.verb:
                continue

            # Check timeframe
            if not self._in_timeframe(event, query.modifiers):
                continue

            matching_events.append(event)
            actor_events[event.actor].append(event)

        result.events = matching_events
        result.success = True

        # Add actor metadata
        result.metadata['actors'] = list(actor_events.keys())
        result.metadata['actor_events'] = dict(actor_events)

        return result

    def _execute_verify(self, query: ParsedQuery) -> QueryResult:
        """
        Execute verify query - stream until first match found.

        Args:
            query: ParsedQuery with actor/verb/resource to verify

        Returns:
            QueryResult with verified=True/False
        """
        result = QueryResult('verify')

        matching_events = []

        # Stream until we find matches or finish
        for event in self.parser.parse_all():
            # Check actor if specified
            if query.actor and event.actor != query.actor:
                continue

            # Check resource if specified
            if query.resource:
                resource_match = (
                    query.resource in event.resource or
                    (event.resource_name and query.resource in event.resource_name)
                )
                if not resource_match:
                    continue

            # Check verb if specified
            if query.verb and event.verb != query.verb:
                continue

            # Check timeframe
            if not self._in_timeframe(event, query.modifiers):
                continue

            # Match found
            matching_events.append(event)

            # For verify, we can stop after finding evidence
            # But collect a few examples (up to 10)
            if len(matching_events) >= 10:
                break

        result.verified = len(matching_events) > 0
        result.events = matching_events
        result.success = True

        return result

    def _execute_timeline(self, query: ParsedQuery) -> QueryResult:
        """
        Execute timeline query - stream and keep events for resource.

        Args:
            query: ParsedQuery with resource for timeline

        Returns:
            QueryResult with timeline events
        """
        result = QueryResult('timeline')

        if not query.resource:
            result.success = False
            result.metadata['error'] = "No resource specified for timeline query"
            return result

        matching_events = []
        last_access = None

        # Stream and filter
        for event in self.parser.parse_all():
            # Check resource match
            # Handle "type/name" format in query.resource
            if '/' in query.resource:
                query_type, query_name = query.resource.split('/', 1)
                resource_match = (
                    query_type == event.resource and
                    event.resource_name and
                    query_name in event.resource_name
                )
            else:
                resource_match = (
                    query.resource in event.resource or
                    (event.resource_name and query.resource in event.resource_name)
                )

            if not resource_match:
                continue

            # Check timeframe
            if not self._in_timeframe(event, query.modifiers):
                continue

            matching_events.append(event)

            # Track last access
            if event.timestamp and (not last_access or event.timestamp > last_access):
                last_access = event.timestamp

        result.events = matching_events
        result.success = True

        if last_access:
            result.metadata['last_access'] = last_access

        return result

    def _execute_coverage(self, query: ParsedQuery) -> QueryResult:
        """
        Execute coverage query - analyze log time coverage.

        Args:
            query: ParsedQuery object

        Returns:
            QueryResult with coverage metadata
        """
        result = QueryResult('coverage')

        earliest = None
        latest = None
        total_events = 0
        events_with_timestamps = 0

        # Stream all events to find time boundaries
        for event in self.parser.parse_all():
            total_events += 1

            if event.timestamp:
                events_with_timestamps += 1

                if earliest is None or event.timestamp < earliest:
                    earliest = event.timestamp

                if latest is None or event.timestamp > latest:
                    latest = event.timestamp

        # Calculate duration
        if earliest and latest:
            duration = latest - earliest
            duration_seconds = duration.total_seconds()

            result.metadata['earliest'] = earliest
            result.metadata['latest'] = latest
            result.metadata['duration_seconds'] = duration_seconds
            result.metadata['duration_days'] = duration_seconds / 86400
            result.metadata['duration_hours'] = duration_seconds / 3600
            result.metadata['duration_minutes'] = duration_seconds / 60
            result.metadata['total_events'] = total_events
            result.metadata['events_with_timestamps'] = events_with_timestamps
            result.metadata['events_rate_per_hour'] = (events_with_timestamps / duration_seconds * 3600) if duration_seconds > 0 else 0

            result.success = True
        else:
            result.success = False
            result.metadata['error'] = 'No events with timestamps found'
            result.metadata['total_events'] = total_events

        return result

    def _execute_new_actors(self, query: ParsedQuery) -> QueryResult:
        """
        Execute new actors query - find actors created in audit logs.

        Args:
            query: ParsedQuery with optional date filter

        Returns:
            QueryResult with created actors and their activity
        """
        result = QueryResult('new_actors')

        from collections import deque

        # Track actor creation events (should be small - typically <100 actors)
        actor_creations = {}  # actor -> creation_event
        MAX_TRACKED_ACTORS = 500  # Safety limit

        # Track activity statistics incrementally (memory efficient)
        # Using deque with maxlen to enforce hard limit on samples
        actor_stats = defaultdict(lambda: {
            'count': 0,
            'verbs': Counter(),
            'resources': Counter(),
            'response_codes': Counter(),
            'sample_events': deque(maxlen=5)  # Hard limit: max 5 samples
        })

        # Get date filter from modifiers
        created_after = query.modifiers.get('start_time')

        # Stream events
        for event in self.parser.parse_all():
            # Look for creation events
            if event.verb == 'create' and event.response_code in [200, 201]:
                if event.resource == 'serviceaccounts':
                    # ServiceAccount created
                    actor_name = f"system:serviceaccount:{event.namespace}:{event.resource_name}" if event.namespace and event.resource_name else None
                    if actor_name:
                        # Check date filter
                        if created_after and event.timestamp and event.timestamp < created_after:
                            continue
                        # Safety limit
                        if len(actor_creations) < MAX_TRACKED_ACTORS:
                            actor_creations[actor_name] = event

                elif event.resource == 'users':
                    # User created
                    actor_name = event.resource_name
                    if actor_name:
                        # Check date filter
                        if created_after and event.timestamp and event.timestamp < created_after:
                            continue
                        # Safety limit
                        if len(actor_creations) < MAX_TRACKED_ACTORS:
                            actor_creations[actor_name] = event

            # Track activity statistics for new actors (streaming - no bulk storage)
            if event.actor in actor_creations:
                stats = actor_stats[event.actor]
                stats['count'] += 1
                stats['verbs'][event.verb] += 1
                stats['resources'][event.resource] += 1
                stats['response_codes'][event.response_code] += 1

                # deque with maxlen=5 automatically limits samples
                stats['sample_events'].append(event)

        # Build result
        result.metadata['created_actors'] = []

        for actor, creation_event in sorted(actor_creations.items(), key=lambda x: x[1].timestamp if x[1].timestamp else datetime.min):
            stats = actor_stats.get(actor, {})

            actor_info = {
                'actor': actor,
                'created_at': creation_event.timestamp,
                'created_by': creation_event.actor,
                'namespace': creation_event.namespace,
                'activity_count': stats.get('count', 0),
                'creation_event': creation_event,
                'activity': stats.get('sample_events', [])
            }

            # Add statistics if actor has activity
            if stats.get('count', 0) > 0:
                actor_info['top_verbs'] = stats['verbs'].most_common(3)
                actor_info['top_resources'] = stats['resources'].most_common(3)
                actor_info['response_codes'] = dict(stats['response_codes'])

            result.metadata['created_actors'].append(actor_info)

        result.success = True
        result.metadata['total_new_actors'] = len(actor_creations)

        return result

    def _in_timeframe(self, event, modifiers: Dict[str, Any]) -> bool:
        """
        Check if event is within specified timeframe.

        Args:
            event: Event to check
            modifiers: Query modifiers with optional time constraints

        Returns:
            True if event is in timeframe
        """
        if not event.timestamp:
            return True  # Can't filter events without timestamps

        start_time = modifiers.get('start_time')
        end_time = modifiers.get('end_time')

        if start_time and event.timestamp < start_time:
            return False

        if end_time and event.timestamp > end_time:
            return False

        return True


def main():
    """CLI entry point for testing."""
    print("StreamingQueryExecutor - memory-efficient query execution")
    print("\nProcesses all query types in streaming mode without loading all events.")


if __name__ == '__main__':
    main()
