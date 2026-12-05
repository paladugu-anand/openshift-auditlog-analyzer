#!/usr/bin/env python3
"""
Query Executor for executing parsed audit queries.

Executes trace, audit, verify, detect, and timeline queries against audit events.
"""

import sys
import os
from typing import List, Dict, Any, Optional

# Add src to path for imports
sys.path.insert(0, os.path.dirname(__file__))
from query_parser import ParsedQuery
from event_filter import EventFilter
from threat_pattern_matcher import ThreatPatternMatcher, Finding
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
        self.findings: List[Finding] = []     # For detect
        self.verified: Optional[bool] = None  # For verify (yes/no)
        self.metadata: Dict[str, Any] = {}    # Additional context

    def __repr__(self):
        """String representation for debugging."""
        return (f"QueryResult(type={self.query_type}, success={self.success}, "
                f"events={len(self.events)}, findings={len(self.findings)})")


class QueryExecutor:
    """Executor for parsed audit queries."""

    def __init__(self, parser: Optional[AuditLogParser] = None,
                 event_filter: Optional[EventFilter] = None,
                 threat_matcher: Optional[ThreatPatternMatcher] = None):
        """
        Initialize query executor.

        Args:
            parser: Optional AuditLogParser instance
            event_filter: Optional EventFilter instance
            threat_matcher: Optional ThreatPatternMatcher instance
        """
        self.parser = parser
        self.filter = event_filter or EventFilter()
        self.matcher = threat_matcher or ThreatPatternMatcher()

    def execute(self, query: ParsedQuery, file_path: Optional[str] = None,
                events: Optional[List[Any]] = None) -> QueryResult:
        """
        Execute parsed query.

        Args:
            query: ParsedQuery object
            file_path: Optional path to audit log file (for parsing)
            events: Optional pre-parsed events list

        Returns:
            QueryResult object
        """
        # Get events
        if events is None:
            if file_path and self.parser:
                events = list(self.parser.parse_all())
            else:
                result = QueryResult(query.query_type)
                result.success = False
                result.metadata['error'] = 'No events or file_path provided'
                return result

        # Route to appropriate execution method
        if query.query_type == 'trace':
            return self._execute_trace(query, events)
        elif query.query_type == 'audit':
            return self._execute_audit(query, events)
        elif query.query_type == 'verify':
            return self._execute_verify(query, events)
        elif query.query_type == 'detect':
            return self._execute_detect(query, events)
        elif query.query_type == 'timeline':
            return self._execute_timeline(query, events)
        else:
            result = QueryResult(query.query_type)
            result.success = False
            result.metadata['error'] = f'Unknown query type: {query.query_type}'
            return result

    def _execute_trace(self, query: ParsedQuery, events: List[Any]) -> QueryResult:
        """
        Execute trace query (actor timeline).

        Args:
            query: ParsedQuery object
            events: List of events

        Returns:
            QueryResult with actor's timeline
        """
        result = QueryResult('trace')

        # Apply filters
        filters = {}
        if query.actor:
            filters['actor'] = query.actor
        if query.resource:
            filters['resource'] = query.resource
        if query.verb:
            filters['verb'] = query.verb
        if 'start_time' in query.modifiers:
            filters['start_time'] = query.modifiers['start_time']
        if 'end_time' in query.modifiers:
            filters['end_time'] = query.modifiers['end_time']
        if query.modifiers.get('external'):
            filters['source_type'] = 'external'

        filtered_events = list(self.filter.apply_filters(iter(events), filters))

        # Sort by timestamp
        filtered_events.sort(key=lambda e: e.timestamp if e.timestamp else datetime.min)

        result.events = filtered_events
        result.success = True
        result.metadata['actor'] = query.actor
        result.metadata['total_events'] = len(filtered_events)

        return result

    def _execute_audit(self, query: ParsedQuery, events: List[Any]) -> QueryResult:
        """
        Execute audit query (who accessed resource).

        Args:
            query: ParsedQuery object
            events: List of events

        Returns:
            QueryResult with actors who accessed resource
        """
        result = QueryResult('audit')

        # Apply filters
        filters = {}
        if query.resource:
            filters['resource'] = query.resource
        if query.verb:
            filters['verb'] = query.verb
        if 'start_time' in query.modifiers:
            filters['start_time'] = query.modifiers['start_time']
        if 'end_time' in query.modifiers:
            filters['end_time'] = query.modifiers['end_time']
        if query.modifiers.get('external'):
            filters['source_type'] = 'external'

        filtered_events = list(self.filter.apply_filters(iter(events), filters))

        # Group by actor
        from collections import defaultdict
        actor_events = defaultdict(list)
        for event in filtered_events:
            actor_events[event.actor].append(event)

        # Sort each actor's events by timestamp
        for actor in actor_events:
            actor_events[actor].sort(key=lambda e: e.timestamp if e.timestamp else datetime.min)

        result.events = filtered_events
        result.success = True
        result.metadata['resource'] = query.resource
        result.metadata['actors'] = list(actor_events.keys())
        result.metadata['actor_events'] = dict(actor_events)

        return result

    def _execute_verify(self, query: ParsedQuery, events: List[Any]) -> QueryResult:
        """
        Execute verify query (did X do Y?).

        Args:
            query: ParsedQuery object
            events: List of events

        Returns:
            QueryResult with yes/no verification
        """
        result = QueryResult('verify')

        # Apply filters
        filters = {}
        if query.actor:
            filters['actor'] = query.actor
        if query.resource:
            filters['resource'] = query.resource
        if query.verb:
            filters['verb'] = query.verb
        if 'start_time' in query.modifiers:
            filters['start_time'] = query.modifiers['start_time']
        if 'end_time' in query.modifiers:
            filters['end_time'] = query.modifiers['end_time']
        if query.modifiers.get('external'):
            filters['source_type'] = 'external'

        filtered_events = list(self.filter.apply_filters(iter(events), filters))

        # Verify: yes if any events match, no otherwise
        result.verified = len(filtered_events) > 0
        result.events = filtered_events
        result.success = True
        result.metadata['actor'] = query.actor
        result.metadata['resource'] = query.resource
        result.metadata['verb'] = query.verb

        return result

    def _execute_detect(self, query: ParsedQuery, events: List[Any]) -> QueryResult:
        """
        Execute detect query (find threats).

        Args:
            query: ParsedQuery object
            events: List of events

        Returns:
            QueryResult with threat findings
        """
        result = QueryResult('detect')

        # Apply time filters if present
        filtered_events = events
        if 'start_time' in query.modifiers or 'end_time' in query.modifiers:
            filtered_events = list(self.filter.filter_by_timeframe(
                iter(events),
                start=query.modifiers.get('start_time'),
                end=query.modifiers.get('end_time')
            ))

        # Detect all threats
        findings = self.matcher.match_all(filtered_events)

        result.findings = findings
        result.success = True
        result.metadata['total_findings'] = len(findings)

        # Count by severity
        severity_counts = {}
        for finding in findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
        result.metadata['severity_counts'] = severity_counts

        return result

    def _execute_timeline(self, query: ParsedQuery, events: List[Any]) -> QueryResult:
        """
        Execute timeline query (when was X accessed).

        Args:
            query: ParsedQuery object
            events: List of events

        Returns:
            QueryResult with chronological timeline
        """
        result = QueryResult('timeline')

        # Apply filters
        filters = {}
        if query.actor:
            filters['actor'] = query.actor
        if query.resource:
            filters['resource'] = query.resource
        if query.verb:
            filters['verb'] = query.verb
        if 'start_time' in query.modifiers:
            filters['start_time'] = query.modifiers['start_time']
        if 'end_time' in query.modifiers:
            filters['end_time'] = query.modifiers['end_time']

        filtered_events = list(self.filter.apply_filters(iter(events), filters))

        # Sort by timestamp
        from datetime import datetime
        filtered_events.sort(key=lambda e: e.timestamp if e.timestamp else datetime.min)

        result.events = filtered_events
        result.success = True
        result.metadata['resource'] = query.resource

        # Add last access time if events found
        if filtered_events:
            result.metadata['last_access'] = filtered_events[-1].timestamp
            result.metadata['first_access'] = filtered_events[0].timestamp

        return result


def main():
    """CLI entry point for testing."""
    print("QueryExecutor - executes parsed audit queries")
    print("\nExample:")
    print("  parser = AuditLogParser('must-gather/')")
    print("  executor = QueryExecutor(parser)")
    print("  result = executor.execute(parsed_query)")
    print("  print(f'Found {len(result.events)} events')")


if __name__ == '__main__':
    main()
