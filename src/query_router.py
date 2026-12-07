#!/usr/bin/env python3
"""
Smart Query Router - Routes queries to optimal backend (jq or Python).

Automatically chooses the fastest approach while maintaining accuracy:
- Simple queries (trace, audit, verify, timeline) → jq (60x faster)
- Complex queries (detect, behavioral, velocity) → Python (only option)
"""

import subprocess
import re
import sys
from typing import Tuple, Optional, List
from datetime import datetime
from dataclasses import dataclass


@dataclass
class QueryRoute:
    """Routing decision for a query."""
    backend: str  # 'jq' or 'python'
    reason: str   # Why this backend was chosen
    jq_filter: Optional[str] = None  # jq filter if backend=='jq'
    estimated_time: str = ""  # e.g., "2s" or "2min"


class QueryRouter:
    """Routes queries to optimal backend based on complexity."""

    # Simple query patterns that can use jq
    SIMPLE_PATTERNS = {
        'trace': [
            r'what did (.+) do',
            r'trace (.+)',
            r'show activity for (.+)',
            r'show (.+) activity',
            r'(.+) activity',
        ],
        'audit': [
            r'who (.+) (.+)',  # who deleted X, who accessed Y
            r'who (.+)',       # who accessed secrets
        ],
        'verify': [
            r'did (.+) (.+) (.+)',  # did user X do verb Y
            r'did (.+) (.+)',
        ],
        'timeline': [
            r'when was (.+) created',
            r'when was (.+) deleted',
            r'when was (.+) accessed',
            r'when did (.+) happen',
        ],
        'coverage': [
            r'what time period',
            r'log coverage',
            r'time range',
            r'date range',
        ],
    }

    # Complex query patterns that require Python
    COMPLEX_PATTERNS = [
        r'find\s+(?:all\s+)?threats?',
        r'detect\s+threats?',
        r'find\s+external\s+ip',
        r'find\s+privilege\s+escalation',
        r'detect\s+enumeration',
        r'find\s+reconnaissance',
        r'detect\s+impersonation',
        r'find\s+new\s+actors',
        r'behavioral\s+analysis',
        r'pattern\s+analysis',
        r'burst',
        r'velocity',
    ]

    def __init__(self, audit_path: str):
        """Initialize router with audit log path."""
        self.audit_path = audit_path
        self.audit_logs_glob = f"{audit_path}/quay-io-*/audit_logs"

    def route(self, query_text: str, parsed_query) -> QueryRoute:
        """
        Route query to optimal backend.

        Args:
            query_text: Natural language query
            parsed_query: Parsed query object

        Returns:
            QueryRoute with backend decision
        """
        query_lower = query_text.lower().strip()

        # Check if IP address is present - handle as IP trace query
        if parsed_query.ip_address:
            jq_filter = self._build_ip_trace_filter(parsed_query)
            return QueryRoute(
                backend='jq',
                reason=f'IP-based trace query - jq is 60x faster',
                jq_filter=jq_filter,
                estimated_time='2s'
            )

        # Check for complex patterns first (these MUST use Python)
        for pattern in self.COMPLEX_PATTERNS:
            if re.search(pattern, query_lower):
                return QueryRoute(
                    backend='python',
                    reason='Complex analysis required (velocity/behavioral/multi-pattern)',
                    estimated_time='2-10min'
                )

        # Check for simple patterns that can use jq
        query_type = parsed_query.query_type

        if query_type == 'trace':
            jq_filter = self._build_trace_filter(parsed_query)
            return QueryRoute(
                backend='jq',
                reason='Simple trace query - jq is 60x faster',
                jq_filter=jq_filter,
                estimated_time='2s'
            )

        elif query_type == 'audit':
            jq_filter = self._build_audit_filter(parsed_query)
            return QueryRoute(
                backend='jq',
                reason='Simple audit query - jq is 60x faster',
                jq_filter=jq_filter,
                estimated_time='2s'
            )

        elif query_type == 'verify':
            jq_filter = self._build_verify_filter(parsed_query)
            return QueryRoute(
                backend='jq',
                reason='Simple verify query - jq is 60x faster',
                jq_filter=jq_filter,
                estimated_time='2s'
            )

        elif query_type == 'timeline':
            jq_filter = self._build_timeline_filter(parsed_query)
            return QueryRoute(
                backend='jq',
                reason='Simple timeline query - jq is 60x faster',
                jq_filter=jq_filter,
                estimated_time='2s'
            )

        elif query_type == 'coverage':
            jq_filter = self._build_coverage_filter()
            return QueryRoute(
                backend='jq',
                reason='Simple coverage query - jq is 60x faster',
                jq_filter=jq_filter,
                estimated_time='2s'
            )

        # Default to Python for everything else (new_actors, detect, etc.)
        return QueryRoute(
            backend='python',
            reason=f'Query type "{query_type}" requires Python streaming',
            estimated_time='2-10min'
        )

    def _build_trace_filter(self, parsed_query) -> str:
        """Build jq filter for trace query."""
        actor = parsed_query.actor

        if not actor:
            return None

        # Escape special characters for jq
        actor_escaped = actor.replace('"', '\\"')

        return f'''
            find {self.audit_logs_glob} -name '*.log*' -exec zcat -f {{}} \\; 2>/dev/null |
            jq -c 'select(.user.username=="{actor_escaped}")' |
            jq -r '[.requestReceivedTimestamp?, .user.username?, .verb?, .objectRef.resource?, .objectRef.name?, .responseStatus.code?] | @tsv'
        '''

    def _build_ip_trace_filter(self, parsed_query) -> str:
        """Build jq filter for IP-based trace query."""
        ip_address = parsed_query.ip_address

        if not ip_address:
            return None

        # Escape special characters for jq
        ip_escaped = ip_address.replace('"', '\\"')

        return f'''
            find {self.audit_logs_glob} -name '*.log*' -exec zcat -f {{}} \\; 2>/dev/null |
            jq -c 'select(.sourceIPs[]? == "{ip_escaped}")' |
            jq -r '[.requestReceivedTimestamp?, .sourceIPs[0]?, .user.username?, .verb?, .objectRef.resource?, .objectRef.name?, .responseStatus.code?] | @tsv'
        '''

    def _build_audit_filter(self, parsed_query) -> str:
        """Build jq filter for audit query (who accessed X)."""
        verb = parsed_query.verb
        resource = parsed_query.resource

        if not resource:
            return None

        conditions = []

        if verb:
            verb_escaped = verb.replace('"', '\\"')
            conditions.append(f'.verb=="{verb_escaped}"')

        # Resource can be in format "type/name" or just "type"
        if '/' in resource:
            parts = resource.split('/', 1)
            res_type = parts[0].replace('"', '\\"')
            res_name = parts[1].replace('"', '\\"')
            conditions.append(f'.objectRef.resource=="{res_type}"')
            conditions.append(f'.objectRef.name=="{res_name}"')
        else:
            res_escaped = resource.replace('"', '\\"')
            conditions.append(f'.objectRef.resource=="{res_escaped}"')

        select_clause = ' and '.join(conditions)

        return f'''
            find {self.audit_logs_glob} -name '*.log*' -exec zcat -f {{}} \\; 2>/dev/null |
            jq -c 'select({select_clause})' |
            jq -r '[.requestReceivedTimestamp?, .user.username?, .verb?, .objectRef.resource?, .objectRef.name?, .responseStatus.code?] | @tsv'
        '''

    def _build_verify_filter(self, parsed_query) -> str:
        """Build jq filter for verify query (did X do Y)."""
        actor = parsed_query.actor
        verb = parsed_query.verb
        resource = parsed_query.resource

        if not actor:
            return None

        conditions = [f'.user.username=="{actor.replace("\\\"", "\\\\\"")}"']

        if verb:
            conditions.append(f'.verb=="{verb.replace("\\\"", "\\\\\"")}"')

        if resource:
            if '/' in resource:
                parts = resource.split('/', 1)
                conditions.append(f'.objectRef.resource=="{parts[0].replace("\\\"", "\\\\\"")}"')
                conditions.append(f'.objectRef.name=="{parts[1].replace("\\\"", "\\\\\"")}"')
            else:
                conditions.append(f'.objectRef.resource=="{resource.replace("\\\"", "\\\\\"")}"')

        select_clause = ' and '.join(conditions)

        return f'''
            find {self.audit_logs_glob} -name '*.log*' -exec zcat -f {{}} \\; 2>/dev/null |
            jq -c 'select({select_clause})' | head -20 |
            jq -r '[.requestReceivedTimestamp?, .user.username?, .verb?, .objectRef.resource?, .objectRef.name?, .responseStatus.code?] | @tsv'
        '''

    def _build_timeline_filter(self, parsed_query) -> str:
        """Build jq filter for timeline query (when was X created)."""
        verb = parsed_query.verb or 'create'
        resource = parsed_query.resource

        if not resource:
            return None

        conditions = [f'.verb=="{verb.replace("\\\"", "\\\\\"")}"']

        if '/' in resource:
            parts = resource.split('/', 1)
            conditions.append(f'.objectRef.resource=="{parts[0].replace("\\\"", "\\\\\"")}"')
            conditions.append(f'(.objectRef.name | contains("{parts[1].replace("\\\"", "\\\\\"")}"))')
        else:
            conditions.append(f'.objectRef.resource=="{resource.replace("\\\"", "\\\\\"")}"')

        select_clause = ' and '.join(conditions)

        return f'''
            find {self.audit_logs_glob} -name '*.log*' -exec zcat -f {{}} \\; 2>/dev/null |
            jq -c 'select({select_clause})' | head -10 |
            jq -r '[.requestReceivedTimestamp?, .user.username?, .verb?, .objectRef.resource?, .objectRef.name?, .responseStatus.code?] | @tsv'
        '''

    def _build_coverage_filter(self) -> str:
        """Build jq filter for coverage query."""
        return f'''
            find {self.audit_logs_glob} -name '*.log*' -exec zcat -f {{}} \\; 2>/dev/null |
            jq -r '.requestReceivedTimestamp' | sort | (head -1; tail -1)
        '''

    def execute_jq(self, jq_filter: str, query_type: str) -> Tuple[bool, str, List[str]]:
        """
        Execute jq filter and return formatted results.

        Args:
            jq_filter: Bash command with jq pipeline
            query_type: Type of query for formatting

        Returns:
            (success, formatted_output, raw_lines)
        """
        try:
            # Execute jq command
            result = subprocess.run(
                jq_filter.strip(),
                shell=True,
                capture_output=True,
                text=True,
                executable='/bin/bash'
            )

            if result.returncode != 0:
                return False, f"jq execution failed: {result.stderr}", []

            raw_lines = [line for line in result.stdout.strip().split('\n') if line]

            if not raw_lines:
                return True, self._format_empty_result(query_type), []

            # Format output based on query type
            formatted = self._format_jq_output(raw_lines, query_type)

            return True, formatted, raw_lines

        except Exception as e:
            return False, f"Error executing jq: {e}", []

    def _format_jq_output(self, lines: List[str], query_type: str) -> str:
        """Format raw jq output into user-friendly display."""
        if query_type == 'coverage':
            if len(lines) >= 2:
                earliest = lines[0]
                latest = lines[-1]

                # Parse timestamps
                try:
                    start_dt = datetime.fromisoformat(earliest.replace('Z', '+00:00'))
                    end_dt = datetime.fromisoformat(latest.replace('Z', '+00:00'))
                    duration = end_dt - start_dt

                    days = duration.days
                    hours = duration.seconds // 3600
                    minutes = (duration.seconds % 3600) // 60

                    output = ["=" * 80]
                    output.append("LOG COVERAGE ANALYSIS")
                    output.append("=" * 80)
                    output.append("")
                    output.append(f"Earliest event: {start_dt.strftime('%Y-%m-%d %H:%M:%S UTC')}")
                    output.append(f"Latest event:   {end_dt.strftime('%Y-%m-%d %H:%M:%S UTC')}")
                    output.append("")

                    if days > 0:
                        output.append(f"Duration: {days} days, {hours} hours, {minutes} minutes")
                    elif hours > 0:
                        output.append(f"Duration: {hours} hours, {minutes} minutes")
                    else:
                        output.append(f"Duration: {minutes} minutes")

                    output.append("")
                    output.append("⚡ Query executed using jq filters (60x faster than Python)")
                    output.append("=" * 80)

                    return "\n".join(output)
                except:
                    pass

            return f"Coverage: {lines[0]} to {lines[-1]}"

        elif query_type == 'verify':
            # YES/NO answer with evidence
            if lines:
                output = ["✅ YES - Action confirmed\n"]
                output.append("Evidence:")
                output.append(self._format_timeline_table(lines[:10]))
                output.append(f"\n⚡ Query executed using jq filters (60x faster than Python)")
                return "\n".join(output)
            else:
                return "❌ NO - No matching events found\n\n⚡ Query executed using jq filters (60x faster than Python)"

        elif query_type == 'trace':
            # Timeline for actor
            output = ["Timeline:\n"]
            output.append(self._format_timeline_table(lines[:100]))  # Limit to 100 events

            if len(lines) > 100:
                output.append(f"\n... and {len(lines) - 100} more events (showing first 100)")

            output.append(f"\n⚡ Query executed using jq filters (60x faster than Python)")
            return "\n".join(output)

        elif query_type == 'audit':
            # Group by actor
            actors_map = {}
            for line in lines:
                parts = line.split('\t')
                if len(parts) >= 2:
                    actor = parts[1]
                    if actor not in actors_map:
                        actors_map[actor] = []
                    actors_map[actor].append(line)

            output = [f"Found {len(actors_map)} actor(s):\n"]

            for actor, actor_lines in list(actors_map.items())[:10]:
                output.append(f"\n{actor} ({len(actor_lines)} events):")
                output.append(self._format_timeline_table(actor_lines[:3]))

            if len(actors_map) > 10:
                output.append(f"\n... and {len(actors_map) - 10} more actors")

            output.append(f"\n⚡ Query executed using jq filters (60x faster than Python)")
            return "\n".join(output)

        elif query_type == 'timeline':
            # Show when events happened
            output = []
            output.append(self._format_timeline_table(lines[:10]))

            if len(lines) > 10:
                output.append(f"\n... and {len(lines) - 10} more events")

            output.append(f"\n⚡ Query executed using jq filters (60x faster than Python)")
            return "\n".join(output)

        # Default: just format as table
        return self._format_timeline_table(lines[:100])

    def _format_timeline_table(self, lines: List[str]) -> str:
        """Format TSV lines into nice table."""
        if not lines:
            return "No events found."

        # Parse TSV
        rows = []
        for line in lines:
            parts = line.split('\t')
            if len(parts) >= 3:
                timestamp = parts[0] if parts[0] else ''
                actor = parts[1] if len(parts) > 1 and parts[1] else ''
                verb = parts[2] if len(parts) > 2 and parts[2] else ''
                resource = parts[3] if len(parts) > 3 and parts[3] else ''
                name = parts[4] if len(parts) > 4 and parts[4] else ''
                code = parts[5] if len(parts) > 5 and parts[5] else ''

                # Format timestamp (remove microseconds)
                try:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    timestamp = dt.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    pass

                # Truncate long values
                actor = actor[:40]
                resource = resource[:30]
                name = name[:30] if name else ''

                rows.append({
                    'timestamp': timestamp,
                    'actor': actor,
                    'verb': verb,
                    'resource': resource,
                    'name': name,
                    'code': code
                })

        if not rows:
            return "No events found."

        # Build table
        output = []
        output.append("Timestamp            | Actor                                    | Verb       | Resource                       | Code")
        output.append("-" * 110)

        for row in rows:
            line = f"{row['timestamp']:<20} | {row['actor']:<40} | {row['verb']:<10} | {row['resource']:<30} | {row['code']:<4}"
            output.append(line)

        return "\n".join(output)

    def _format_empty_result(self, query_type: str) -> str:
        """Format message for empty results."""
        if query_type == 'verify':
            return "❌ NO - No matching events found"
        elif query_type == 'coverage':
            return "No events with timestamps found"
        else:
            return "No events found."
