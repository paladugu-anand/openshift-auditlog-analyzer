#!/usr/bin/env python3
"""
Main Audit Log Analyzer CLI.

Integrates all components to provide natural language query interface.
"""

import sys
import os
import re
from typing import Optional

# Add src to path
sys.path.insert(0, os.path.dirname(__file__))

from audit_log_parser import AuditLogParser
from query_parser import QueryParser
from output_formatter import OutputFormatter
from confidence_handler import ConfidenceHandler
from result_handler import ResultHandler
from config import Config
from streaming_query_executor import StreamingQueryExecutor
from entity_extractor import EntityExtractor
from query_router import QueryRouter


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
        self.executor = StreamingQueryExecutor(self.parser, self.config)
        self.formatter = OutputFormatter()
        self.confidence_handler = ConfidenceHandler()
        self.router = QueryRouter(audit_path)

    def analyze(self, query_text: str, auto_execute: bool = True) -> str:
        """
        Analyze audit logs with natural language query.

        Args:
            query_text: Natural language query
            auto_execute: Execute high-confidence queries automatically

        Returns:
            Formatted result string
        """
        # Handle help command
        if query_text.strip().lower() in ['help', '?', 'help me', 'show help', 'commands']:
            return self._show_help()

        # Check if query has relative timeframe (last hour, last 2 days, etc.)
        log_end_time = None
        if self._has_relative_time(query_text):
            print("Detecting relative timeframe - scanning for log bounds...", file=sys.stderr)
            log_end_time = self.executor._find_latest_timestamp()
            if log_end_time:
                print(f"Latest log timestamp: {log_end_time.strftime('%Y-%m-%d %H:%M:%S')}", file=sys.stderr)

        # Parse query (with log end time if relative timeframe detected)
        from entity_extractor import EntityExtractor
        entities_dict = {
            'actors': EntityExtractor.extract_actors(query_text),
            'resources': EntityExtractor.extract_resources(query_text),
            'verbs': EntityExtractor.extract_verbs(query_text),
            'timeframe': EntityExtractor.extract_timeframe(query_text, log_end_time),
            'modifiers': EntityExtractor.extract_modifiers(query_text),
        }

        # Use standard parser but we'll override timeframe if needed
        parsed_query = self.query_parser.parse(query_text)

        # Override timeframe with log-relative one if we calculated it
        if log_end_time and entities_dict['timeframe']:
            start_time, end_time = entities_dict['timeframe']
            parsed_query.modifiers['start_time'] = start_time
            parsed_query.modifiers['end_time'] = end_time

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
        # Route query to optimal backend
        route = self.router.route(parsed_query.raw_query, parsed_query)

        print(f"Backend: {route.backend.upper()} ({route.reason})", file=sys.stderr)

        # If jq backend, execute with jq
        if route.backend == 'jq' and route.jq_filter:
            print(f"Executing optimized query (estimated: {route.estimated_time})...", file=sys.stderr)
            success, output, raw_lines = self.router.execute_jq(route.jq_filter, parsed_query.query_type)

            if success:
                return output
            else:
                # jq failed, fall back to Python
                print(f"jq failed: {output}", file=sys.stderr)
                print("Falling back to Python streaming...", file=sys.stderr)

        # Execute query using streaming executor (all query types)
        print(f"Streaming audit events (estimated: {route.estimated_time})...", file=sys.stderr)

        try:
            result = self.executor.execute(parsed_query)
            print(f"Query completed\n", file=sys.stderr)
        except Exception as e:
            import traceback
            print(f"Error during query execution:", file=sys.stderr)
            traceback.print_exc()
            raise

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

                # Show sample audit log evidence
                output_lines.append(self.formatter.format_event_samples(
                    result.events,
                    max_samples=5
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

                # Show sample audit log evidence from all actors
                output_lines.append(self.formatter.format_event_samples(
                    result.events[:20],  # Show samples from first 20 events
                    max_samples=5
                ))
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

                # Show sample audit log evidence
                output_lines.append(self.formatter.format_event_samples(
                    result.events,
                    max_samples=5
                ))
            else:
                output_lines.append(f"No activity found for {parsed_query.actor}")

        elif result.query_type == 'coverage':
            # Format coverage information
            if result.metadata.get('earliest') and result.metadata.get('latest'):
                earliest = result.metadata['earliest']
                latest = result.metadata['latest']
                duration_days = result.metadata['duration_days']
                duration_hours = result.metadata['duration_hours']
                total_events = result.metadata['total_events']
                events_rate = result.metadata.get('events_rate_per_hour', 0)

                output_lines.append("=" * 80)
                output_lines.append("LOG COVERAGE ANALYSIS")
                output_lines.append("=" * 80)
                output_lines.append("")
                output_lines.append(f"Earliest event: {earliest.strftime('%Y-%m-%d %H:%M:%S UTC')}")
                output_lines.append(f"Latest event:   {latest.strftime('%Y-%m-%d %H:%M:%S UTC')}")
                output_lines.append("")

                # Format duration nicely
                days = int(duration_days)
                hours = int(duration_hours % 24)
                minutes = int((duration_hours * 60) % 60)

                if days > 0:
                    output_lines.append(f"Duration: {days} days, {hours} hours, {minutes} minutes")
                elif hours > 0:
                    output_lines.append(f"Duration: {hours} hours, {minutes} minutes")
                else:
                    output_lines.append(f"Duration: {minutes} minutes")

                output_lines.append("")
                output_lines.append(f"Total events: {total_events:,}")
                output_lines.append(f"Average rate: {events_rate:,.0f} events/hour")
                output_lines.append("")
                output_lines.append("=" * 80)
            else:
                output_lines.append("No events with timestamps found in logs")

        elif result.query_type == 'new_actors':
            # Format new actors information
            created_actors = result.metadata.get('created_actors', [])
            total = result.metadata.get('total_new_actors', 0)

            if created_actors:
                output_lines.append("=" * 80)
                output_lines.append("NEW ACTORS DETECTED")
                output_lines.append("=" * 80)
                output_lines.append("")
                output_lines.append(f"Found {total} new actor(s) created in audit logs:\n")

                for idx, actor_info in enumerate(created_actors, 1):
                    actor = actor_info['actor']
                    created_at = actor_info['created_at']
                    created_by = actor_info['created_by']
                    activity_count = actor_info['activity_count']
                    namespace = actor_info.get('namespace', '')

                    output_lines.append(f"{idx}. {actor}")
                    output_lines.append(f"   Created: {created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
                    output_lines.append(f"   Created by: {created_by}")

                    if namespace:
                        output_lines.append(f"   Namespace: {namespace}")

                    output_lines.append(f"   Activity: {activity_count} events")

                    # Show top actions if available
                    if actor_info.get('top_verbs'):
                        verbs_str = ', '.join(f"{verb}({count})" for verb, count in actor_info['top_verbs'])
                        output_lines.append(f"   Top actions: {verbs_str}")

                    if actor_info.get('top_resources'):
                        resources_str = ', '.join(f"{res}({count})" for res, count in actor_info['top_resources'])
                        output_lines.append(f"   Top resources: {resources_str}")

                    # Show response code distribution
                    if actor_info.get('response_codes'):
                        codes = actor_info['response_codes']
                        codes_str = ', '.join(f"{code}:{count}" for code, count in sorted(codes.items()))
                        output_lines.append(f"   Response codes: {codes_str}")

                        # Flag suspicious patterns (only if we have activity data)
                        suspicious = []
                        if codes.get(403, 0) > 10:
                            suspicious.append(f"{codes[403]} permission denials")
                        if 'secret' in str(actor_info.get('top_resources', [])):
                            suspicious.append("accessing secrets")
                        if 'clusterrolebinding' in str(actor_info.get('top_resources', [])):
                            suspicious.append("accessing ClusterRoleBindings")

                        if suspicious:
                            output_lines.append(f"   ⚠️  Suspicious: {', '.join(suspicious)}")

                    output_lines.append("")

                output_lines.append("=" * 80)
            else:
                output_lines.append("No new actors found in audit logs")

        # Add backend indicator for Python streaming queries
        if route.backend == 'python':
            output_lines.append("")
            output_lines.append("⚙️  Query executed using Python streaming (required for complex analysis)")

        return "\n".join(output_lines)

    def _show_help(self) -> str:
        """Show help with available query types and examples."""
        return """
OpenShift Audit Log Analyzer - Help

═══════════════════════════════════════════════════════════════════
QUICK START COMMANDS
═══════════════════════════════════════════════════════════════════

find all threats
what did kube:admin do in the last hour?
what time period do these logs cover?
find new actors created after 2026-12-01

═══════════════════════════════════════════════════════════════════
CORE QUERIES
═══════════════════════════════════════════════════════════════════

Trace Activity:
  what did kube:admin do?
  trace serviceaccount argocd-manager
  show activity for system:masters

Audit Access:
  who deleted secret/github-token?
  who accessed production namespace?
  who created clusterrolebinding test-admin?

Verify Actions:
  did user admin create clusterrolebindings?
  did anyone access secrets from external IP?

Timeline:
  when was secret/db-password last accessed?

═══════════════════════════════════════════════════════════════════
THREAT DETECTION
═══════════════════════════════════════════════════════════════════

find all threats              - Run all detections
find external ips             - External IP access
find privilege escalation     - RBAC changes
detect secret enumeration     - Credential harvesting
find reconnaissance           - Permission probing
detect anonymous access       - Unauthenticated bursts
find impersonation activity   - Impersonation abuse

═══════════════════════════════════════════════════════════════════
UTILITY QUERIES
═══════════════════════════════════════════════════════════════════

what time period do these logs cover?
find new actors created after 2026-12-01

═══════════════════════════════════════════════════════════════════
TIME FILTERS
═══════════════════════════════════════════════════════════════════

Add to any query:
  in the last hour
  in the last 30 minutes
  in the last 2 hours
  after 2026-12-01

═══════════════════════════════════════════════════════════════════
TIPS
═══════════════════════════════════════════════════════════════════

• All queries use natural language - no fixed syntax
• Use either format: secret/name OR secret name
• Usernames with colons work: kube:admin, system:masters
• Type exact examples above or phrase naturally
• Full documentation: QUERY-REFERENCE.md
"""

    def _has_relative_time(self, query: str) -> bool:
        """Check if query contains relative time expressions."""
        relative_patterns = [
            r'last\s+\d+\s+(?:second|minute|hour|day)',  # last 2 hours
            r'last\s+(?:second|minute|hour|day)',         # last hour
            r'in\s+the\s+last\s+(?:second|minute|hour|day)',  # in the last hour
            r'past\s+\d+\s+(?:second|minute|hour|day)',   # past 3 days
            r'\btoday\b',
            r'\byesterday\b',
        ]
        query_lower = query.lower()
        for pattern in relative_patterns:
            if re.search(pattern, query_lower):
                return True
        return False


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
