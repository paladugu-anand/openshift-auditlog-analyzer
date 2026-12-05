#!/usr/bin/env python3
"""
Result Handler for managing large result sets.

Provides guidance and suggestions when query results are too large.
"""

from typing import List, Dict, Any
from collections import Counter


class ResultHandler:
    """Handler for large result sets."""

    # Thresholds
    THRESHOLD_SUGGEST = 50      # Suggest filtering above this
    THRESHOLD_WARN = 500        # Warn about very large results
    MAX_DISPLAY_DEFAULT = 50    # Default display limit

    @staticmethod
    def should_summarize(events: List[Any]) -> bool:
        """
        Check if results should be summarized.

        Args:
            events: List of events

        Returns:
            True if should show summary instead of full results
        """
        return len(events) >= ResultHandler.THRESHOLD_SUGGEST

    @staticmethod
    def generate_summary(events: List[Any], query_type: str) -> Dict[str, Any]:
        """
        Generate summary statistics for large result sets.

        Args:
            events: List of events
            query_type: Type of query (trace/audit/timeline)

        Returns:
            Dictionary with summary statistics
        """
        summary = {
            'total_events': len(events),
            'unique_actors': len(set(e.actor for e in events)),
            'unique_resources': len(set(e.resource for e in events)),
            'unique_namespaces': len(set(e.namespace for e in events if e.namespace)),
        }

        # Count by namespace
        namespace_counts = Counter(e.namespace for e in events if e.namespace)
        summary['top_namespaces'] = namespace_counts.most_common(5)

        # Count by resource
        resource_counts = Counter(e.resource for e in events)
        summary['top_resources'] = resource_counts.most_common(5)

        # Count by verb
        verb_counts = Counter(e.verb for e in events)
        summary['top_verbs'] = verb_counts.most_common(5)

        # Count by actor
        actor_counts = Counter(e.actor for e in events)
        summary['top_actors'] = actor_counts.most_common(5)

        # Response codes
        response_counts = Counter(e.response_code for e in events)
        summary['response_codes'] = dict(response_counts.most_common(5))

        return summary

    @staticmethod
    def generate_suggestions(events: List[Any], query_type: str,
                            parsed_query: Any) -> List[str]:
        """
        Generate filtering suggestions for narrowing results.

        Args:
            events: List of events
            query_type: Type of query
            parsed_query: ParsedQuery object

        Returns:
            List of suggestion strings
        """
        suggestions = []

        # Get summary
        summary = ResultHandler.generate_summary(events, query_type)

        # Suggest time filtering if not already applied
        if 'start_time' not in parsed_query.modifiers:
            suggestions.append('Add time filter: "in the last hour"')

        # Suggest namespace filtering for large sets
        if summary['unique_namespaces'] > 1 and not parsed_query.modifiers.get('namespace'):
            top_ns = summary['top_namespaces'][0] if summary['top_namespaces'] else None
            if top_ns:
                suggestions.append(f'Filter by namespace: "in namespace {top_ns[0]}"')

        # Suggest verb filtering if many different verbs
        if len(summary['top_verbs']) > 2 and not parsed_query.verb:
            top_verb = summary['top_verbs'][0][0]
            suggestions.append(f'Filter by action: "{top_verb} operations"')

        # For trace queries with generic actors, suggest more specific actor
        if query_type == 'trace' and summary['total_events'] > 100:
            if parsed_query.actor and 'default' in parsed_query.actor.lower():
                suggestions.append('Use more specific actor name (avoid generic names like "default")')

        return suggestions

    @staticmethod
    def format_large_result_message(events: List[Any], query_type: str,
                                    parsed_query: Any, max_display: int = None) -> str:
        """
        Format message for large result sets.

        Args:
            events: List of events
            query_type: Type of query
            parsed_query: ParsedQuery object
            max_display: Maximum events to display

        Returns:
            Formatted message string
        """
        total = len(events)
        max_display = max_display or ResultHandler.MAX_DISPLAY_DEFAULT

        lines = []

        # Warning for very large results
        if total >= ResultHandler.THRESHOLD_WARN:
            lines.append(f"⚠️  Found {total} events - this is a very large result set.\n")
        else:
            lines.append(f"Found {total} events.\n")

        # Generate summary
        summary = ResultHandler.generate_summary(events, query_type)

        # Show summary statistics
        lines.append("Summary:")
        lines.append(f"  Total events: {summary['total_events']}")
        lines.append(f"  Unique actors: {summary['unique_actors']}")
        lines.append(f"  Unique resources: {summary['unique_resources']}")

        if summary['unique_namespaces'] > 0:
            lines.append(f"  Unique namespaces: {summary['unique_namespaces']}")

        lines.append("")

        # Show top breakdowns
        if summary['top_namespaces']:
            lines.append("Top namespaces by activity:")
            for ns, count in summary['top_namespaces']:
                lines.append(f"  - {ns}: {count} events")
            lines.append("")

        if summary['top_resources']:
            lines.append("Top resources accessed:")
            for resource, count in summary['top_resources'][:5]:
                lines.append(f"  - {resource}: {count} events")
            lines.append("")

        if summary['top_verbs']:
            lines.append("Top actions:")
            for verb, count in summary['top_verbs']:
                lines.append(f"  - {verb}: {count} events")
            lines.append("")

        # Show response code breakdown
        if summary['response_codes']:
            lines.append("Response codes:")
            for code, count in sorted(summary['response_codes'].items()):
                lines.append(f"  - {code}: {count} events")
            lines.append("")

        # Generate suggestions
        suggestions = ResultHandler.generate_suggestions(events, query_type, parsed_query)

        if suggestions:
            lines.append("Narrow your search:")
            for suggestion in suggestions:
                lines.append(f"  - {suggestion}")
            lines.append("")

        # Show that we're displaying limited results
        if total > max_display:
            lines.append(f"Showing first {max_display} of {total} events:")
        else:
            lines.append(f"Showing all {total} events:")

        return "\n".join(lines)


def main():
    """CLI entry point for testing."""
    print("ResultHandler - manages large result sets")
    print(f"\nThresholds:")
    print(f"  Suggest filtering: {ResultHandler.THRESHOLD_SUGGEST}+ events")
    print(f"  Warn: {ResultHandler.THRESHOLD_WARN}+ events")
    print(f"  Default display: {ResultHandler.MAX_DISPLAY_DEFAULT} events")


if __name__ == '__main__':
    main()
