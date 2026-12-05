#!/usr/bin/env python3
"""
Main Audit Log Analyzer CLI.

Integrates all components to provide natural language query interface.
"""

import sys
import os
from typing import Optional

# Add src to path
sys.path.insert(0, os.path.dirname(__file__))

from audit_log_parser import AuditLogParser
from query_parser import QueryParser
from query_executor import QueryExecutor
from output_formatter import OutputFormatter
from confidence_handler import ConfidenceHandler
from result_handler import ResultHandler
from config import Config


class AuditAnalyzer:
    """Main audit log analyzer."""

    def __init__(self, audit_path: str, config: Optional[Config] = None):
        """
        Initialize analyzer.

        Args:
            audit_path: Path to must-gather or audit log file
            config: Optional Config instance
        """
        self.audit_path = audit_path
        self.config = config or Config()

        # Initialize components
        self.parser = AuditLogParser(audit_path)
        self.query_parser = QueryParser()
        self.executor = QueryExecutor(self.parser)
        self.formatter = OutputFormatter()
        self.confidence_handler = ConfidenceHandler()

        # Cache parsed events (lazy load)
        self._events = None

    def analyze(self, query_text: str, auto_execute: bool = True) -> str:
        """
        Analyze audit logs with natural language query.

        Args:
            query_text: Natural language query
            auto_execute: Execute high-confidence queries automatically

        Returns:
            Formatted result string
        """
        # Parse query
        parsed_query = self.query_parser.parse(query_text)

        # Handle confidence
        action = self.confidence_handler.handle(parsed_query)

        if action.action_type == 'execute' or (auto_execute and action.action_type == 'confirm'):
            # Execute query
            return self._execute_query(parsed_query)

        elif action.action_type == 'confirm':
            # Return confirmation prompt
            return action.message

        elif action.action_type == 'offer_options':
            # Return options
            output = [action.message]
            for i, option in enumerate(action.options, 1):
                output.append(f"  {i}. {option}")
            output.append("\nWhich option did you mean?")
            return "\n".join(output)

        elif action.action_type == 'ask_rephrase':
            # Return rephrase request
            return action.message

        else:
            return f"Unknown action: {action.action_type}"

    def _execute_query(self, parsed_query) -> str:
        """
        Execute parsed query and format results.

        Args:
            parsed_query: ParsedQuery object

        Returns:
            Formatted result string
        """
        # Load events if not cached
        if self._events is None:
            print("Loading audit events...", file=sys.stderr)
            self._events = list(self.parser.parse_all())
            print(f"Loaded {len(self._events)} events\n", file=sys.stderr)

        # Execute query
        result = self.executor.execute(parsed_query, events=self._events)

        if not result.success:
            return f"Query failed: {result.metadata.get('error', 'Unknown error')}"

        # Format output based on query type
        output_lines = []

        if result.query_type == 'detect':
            # Format findings
            if result.findings:
                output_lines.append(self.formatter.format_findings(result.findings))
            else:
                output_lines.append("✅ No threats detected.")

        elif result.query_type == 'verify':
            # Format verification result
            if result.verified:
                output_lines.append("✅ YES - Action confirmed\n")
                if result.events:
                    output_lines.append("Evidence:")
                    output_lines.append(self.formatter.format_timeline(
                        result.events,
                        max_rows=self.config.max_display_events
                    ))
            else:
                output_lines.append("❌ NO - No matching events found")

        elif result.query_type == 'timeline':
            # Format timeline
            if result.events:
                if 'last_access' in result.metadata:
                    last = result.metadata['last_access']
                    output_lines.append(f"Last access: {last.strftime('%Y-%m-%d %H:%M:%S')}\n")

                output_lines.append(self.formatter.format_timeline(
                    result.events,
                    max_rows=self.config.max_display_events
                ))
            else:
                output_lines.append("No events found.")

        elif result.query_type == 'audit':
            # Format audit (grouped by actor)
            if result.events:
                actors = result.metadata.get('actors', [])
                output_lines.append(f"Actors who accessed {parsed_query.resource}:\n")

                # Show summary by actor
                actor_events = result.metadata.get('actor_events', {})
                for actor in actors[:10]:  # Limit to top 10 actors
                    events = actor_events.get(actor, [])
                    output_lines.append(f"\n{actor} ({len(events)} events):")
                    # Show first 3 events per actor
                    actor_timeline = self.formatter.format_timeline(events[:3], max_rows=3)
                    output_lines.append(actor_timeline)

                if len(actors) > 10:
                    output_lines.append(f"\n... and {len(actors) - 10} more actors")
            else:
                output_lines.append("No access events found.")

        elif result.query_type == 'trace':
            # Format trace (actor timeline)
            if result.events:
                actor = parsed_query.actor or "unknown"

                # Check if results are large
                if ResultHandler.should_summarize(result.events):
                    # Show summary and suggestions
                    summary_msg = ResultHandler.format_large_result_message(
                        result.events,
                        result.query_type,
                        parsed_query,
                        self.config.max_display_events
                    )
                    output_lines.append(summary_msg)
                    output_lines.append("")
                else:
                    output_lines.append(f"Timeline for {actor}:\n")

                output_lines.append(self.formatter.format_timeline(
                    result.events,
                    max_rows=self.config.max_display_events
                ))
            else:
                output_lines.append(f"No activity found for {parsed_query.actor}")

        return "\n".join(output_lines)


def main():
    """CLI entry point."""
    if len(sys.argv) < 3:
        print("Usage: analyzer.py <must-gather-path> <query>")
        print("\nExamples:")
        print("  analyzer.py /path/to/must-gather 'what did user admin do?'")
        print("  analyzer.py /path/to/must-gather 'who deleted secret/github-token?'")
        print("  analyzer.py /path/to/must-gather 'detect threats'")
        print("  analyzer.py /path/to/must-gather 'find external IP access'")
        sys.exit(1)

    audit_path = sys.argv[1]
    query = sys.argv[2]

    try:
        analyzer = AuditAnalyzer(audit_path)
        result = analyzer.analyze(query)
        print(result)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
