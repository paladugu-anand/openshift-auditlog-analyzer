#!/usr/bin/env python3
"""
Event Filter for filtering audit events by various criteria.

Provides generator-based filtering to work efficiently with large event streams.
"""

from typing import Generator, Optional, Any
from datetime import datetime
import sys
import os

# Add src to path for imports
sys.path.insert(0, os.path.dirname(__file__))
from ip_classifier import IPClassifier


class EventFilter:
    """Filter for audit events."""

    def __init__(self):
        """Initialize event filter."""
        self.ip_classifier = IPClassifier()

    def filter_by_actor(self, events: Generator, actor: str) -> Generator[Any, None, None]:
        """
        Filter events by actor (exact match or prefix).

        Args:
            events: Generator of Event objects
            actor: Actor username or ServiceAccount name

        Yields:
            Events matching the actor
        """
        for event in events:
            # Exact match
            if event.actor == actor:
                yield event
            # Prefix match for ServiceAccounts (allow shortened names)
            elif actor in event.actor:
                yield event

    def filter_by_resource(self, events: Generator, resource: str) -> Generator[Any, None, None]:
        """
        Filter events by resource.

        Supports both resource type (e.g., "secrets") and resource/name format
        (e.g., "secrets/db-password").

        Args:
            events: Generator of Event objects
            resource: Resource type or resource/name

        Yields:
            Events matching the resource
        """
        # Parse resource/name format
        if '/' in resource:
            resource_type, resource_name = resource.split('/', 1)
        else:
            resource_type = resource
            resource_name = None

        for event in events:
            # Match resource type
            if event.resource != resource_type:
                continue

            # If resource_name specified, must match
            if resource_name and event.resource_name != resource_name:
                continue

            yield event

    def filter_by_verb(self, events: Generator, verb: str) -> Generator[Any, None, None]:
        """
        Filter events by verb.

        Args:
            events: Generator of Event objects
            verb: Action verb (get, list, create, update, delete, etc.)

        Yields:
            Events matching the verb
        """
        verb_lower = verb.lower()

        for event in events:
            if event.verb.lower() == verb_lower:
                yield event

    def filter_by_namespace(self, events: Generator, namespace: str) -> Generator[Any, None, None]:
        """
        Filter events by namespace.

        Args:
            events: Generator of Event objects
            namespace: Namespace name

        Yields:
            Events in the specified namespace
        """
        for event in events:
            if event.namespace == namespace:
                yield event

    def filter_by_timeframe(self, events: Generator,
                           start: Optional[datetime] = None,
                           end: Optional[datetime] = None) -> Generator[Any, None, None]:
        """
        Filter events by time range.

        Args:
            events: Generator of Event objects
            start: Start datetime (inclusive), None for no lower bound
            end: End datetime (inclusive), None for no upper bound

        Yields:
            Events within the time range
        """
        for event in events:
            if not event.timestamp:
                continue

            # Check start bound
            if start and event.timestamp < start:
                continue

            # Check end bound
            if end and event.timestamp > end:
                continue

            yield event

    def filter_by_response_code(self, events: Generator, code: int) -> Generator[Any, None, None]:
        """
        Filter events by HTTP response code.

        Args:
            events: Generator of Event objects
            code: HTTP response code (200, 403, 404, etc.)

        Yields:
            Events with matching response code
        """
        for event in events:
            if event.response_code == code:
                yield event

    def filter_by_source(self, events: Generator, source_type: str) -> Generator[Any, None, None]:
        """
        Filter events by source IP classification.

        Args:
            events: Generator of Event objects
            source_type: 'internal' or 'external'

        Yields:
            Events from the specified source type
        """
        source_type_lower = source_type.lower()

        if source_type_lower not in ['internal', 'external']:
            raise ValueError(f"source_type must be 'internal' or 'external', got: {source_type}")

        for event in events:
            if event.source_ip == 'unknown':
                continue

            try:
                classification = self.ip_classifier.classify(event.source_ip)
                if classification == source_type_lower:
                    yield event
            except ValueError:
                # Skip invalid IPs
                continue

    def filter_by_subresource(self, events: Generator, subresource: str) -> Generator[Any, None, None]:
        """
        Filter events by subresource (exec, attach, portforward, etc.).

        Args:
            events: Generator of Event objects
            subresource: Subresource name

        Yields:
            Events with matching subresource
        """
        for event in events:
            if event.subresource == subresource:
                yield event

    def apply_filters(self, events: Generator, filters: dict) -> Generator[Any, None, None]:
        """
        Apply multiple filters (AND logic).

        Args:
            events: Generator of Event objects
            filters: Dictionary of filter criteria
                - actor: str
                - resource: str
                - verb: str
                - namespace: str
                - start_time: datetime
                - end_time: datetime
                - response_code: int
                - source_type: str (internal/external)
                - subresource: str

        Yields:
            Events matching all filters
        """
        result = events

        # Apply each filter in sequence
        if 'actor' in filters:
            result = self.filter_by_actor(result, filters['actor'])

        if 'resource' in filters:
            result = self.filter_by_resource(result, filters['resource'])

        if 'verb' in filters:
            result = self.filter_by_verb(result, filters['verb'])

        if 'namespace' in filters:
            result = self.filter_by_namespace(result, filters['namespace'])

        if 'start_time' in filters or 'end_time' in filters:
            result = self.filter_by_timeframe(
                result,
                start=filters.get('start_time'),
                end=filters.get('end_time')
            )

        if 'response_code' in filters:
            result = self.filter_by_response_code(result, filters['response_code'])

        if 'source_type' in filters:
            result = self.filter_by_source(result, filters['source_type'])

        if 'subresource' in filters:
            result = self.filter_by_subresource(result, filters['subresource'])

        # Yield filtered results
        yield from result


def main():
    """CLI entry point for testing."""
    print("EventFilter - use in combination with AuditLogParser")
    print("Example:")
    print("  parser = AuditLogParser('must-gather/')")
    print("  filter = EventFilter()")
    print("  events = filter.filter_by_actor(parser.parse_all(), 'admin')")
    print("  for event in events:")
    print("      print(event)")


if __name__ == '__main__':
    main()
