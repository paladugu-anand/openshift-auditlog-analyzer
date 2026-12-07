#!/usr/bin/env python3
"""
Output Formatter for audit log analysis results.

Formats events and findings into human-readable and machine-readable outputs.
"""

import json
from typing import List, Dict, Any, Optional
from datetime import datetime


class OutputFormatter:
    """Formatter for audit events and threat findings."""

    # Severity indicators
    SEVERITY_ICONS = {
        'critical': '🔴 CRITICAL',
        'high': '🟠 HIGH',
        'medium': '🟡 MEDIUM',
        'low': '🟢 LOW',
    }

    @staticmethod
    def format_timeline(events: List[Any], max_rows: Optional[int] = None) -> str:
        """
        Format events as a timeline table.

        Args:
            events: List of Event objects
            max_rows: Maximum rows to display (None for all)

        Returns:
            Formatted timeline string
        """
        if not events:
            return "No events found."

        # Limit display if requested
        display_events = events[:max_rows] if max_rows else events
        total = len(events)
        truncated = total - len(display_events) if max_rows else 0

        lines = []
        lines.append("Timeline:")
        lines.append("")

        # Header
        lines.append(f"{'Timestamp':<20} | {'Actor':<40} | {'Verb':<10} | {'Resource':<30} | {'Code':<4}")
        lines.append("-" * 110)

        # Events
        for event in display_events:
            timestamp = event.timestamp.strftime('%Y-%m-%d %H:%M:%S') if event.timestamp else 'unknown'
            actor = OutputFormatter._truncate(event.actor, 40)
            verb = OutputFormatter._truncate(event.verb, 10)

            # Format resource
            resource = event.resource
            if event.resource_name:
                resource = f"{event.resource}/{event.resource_name}"
            if event.subresource:
                resource = f"{resource}/{event.subresource}"
            resource = OutputFormatter._truncate(resource, 30)

            code = str(event.response_code)

            lines.append(f"{timestamp:<20} | {actor:<40} | {verb:<10} | {resource:<30} | {code:<4}")

        # Summary
        if truncated > 0:
            lines.append("")
            lines.append(f"... {truncated} more events (showing first {len(display_events)} of {total})")

        lines.append("")
        lines.append(f"Total: {total} events")

        return "\n".join(lines)

    @staticmethod
    def format_findings(findings: List[Any]) -> str:
        """
        Format threat findings by severity.

        Args:
            findings: List of Finding objects

        Returns:
            Formatted findings string
        """
        if not findings:
            return "✅ No threats detected."

        # Separate active and suppressed findings
        active_findings = [f for f in findings if not f.metadata.get('suppressed', False)]
        suppressed_findings = [f for f in findings if f.metadata.get('suppressed', False)]

        # Group active findings by severity
        by_severity = {}
        for finding in active_findings:
            severity = finding.severity
            if severity not in by_severity:
                by_severity[severity] = []
            by_severity[severity].append(finding)

        lines = []

        # Display in severity order: critical, high, medium, low
        for severity in ['critical', 'high', 'medium', 'low']:
            if severity not in by_severity:
                continue

            severity_findings = by_severity[severity]
            icon = OutputFormatter.SEVERITY_ICONS.get(severity, severity.upper())
            lines.append(f"\n{icon}: {len(severity_findings)} finding(s)\n")

            for idx, finding in enumerate(severity_findings, 1):
                # Title
                lines.append(f"{idx}. {finding.description}")

                # Always show actor
                lines.append(f"   Actor: {finding.actor}")

                # Always show count if > 1
                if hasattr(finding, 'count') and finding.count > 1:
                    lines.append(f"   Count: {finding.count}")

                # Standardized metadata display
                if hasattr(finding, 'metadata') and finding.metadata:
                    # Priority order for consistent display
                    priority_fields = [
                        ('pattern', 'Pattern'),
                        ('scope', 'Scope'),
                        ('risk_reason', 'Risk'),
                        ('resource', 'Resource'),
                        ('resource_name', 'Name'),
                        ('resource_risk', 'Resource Risk'),
                    ]

                    # Display priority fields first (if present)
                    for key, label in priority_fields:
                        if key in finding.metadata:
                            value = finding.metadata[key]
                            # Skip if value is None, empty, or 'unknown'
                            if value and value != 'unknown':
                                lines.append(f"   {label}: {value}")

                    # Display remaining metadata (excluding internal fields)
                    skip_fields = {
                        'threshold', 'window', 'suppressed', 'suppress_reason',
                        'behavior_pattern', 'behavior_confidence', 'is_human_actor',
                        # Already shown as priority
                        'pattern', 'scope', 'risk_reason', 'resource', 'resource_name', 'resource_risk'
                    }

                    for key, value in finding.metadata.items():
                        if key not in skip_fields and value and value != 'unknown':
                            # Format key nicely (convert underscores to spaces, title case)
                            label = key.replace('_', ' ').title()
                            lines.append(f"   {label}: {value}")

                # Display sample audit log events as evidence
                if hasattr(finding, 'events') and finding.events:
                    # Show up to 5 sample events
                    num_samples = min(5, len(finding.events))
                    lines.append(f"\n   Evidence ({num_samples} of {len(finding.events)} events):")

                    for i, event in enumerate(finding.events[:num_samples], 1):
                        timestamp = event.timestamp.strftime('%Y-%m-%d %H:%M:%S') if hasattr(event, 'timestamp') and event.timestamp else 'unknown'

                        # Build resource path
                        resource = event.resource if hasattr(event, 'resource') else 'unknown'
                        if hasattr(event, 'resource_name') and event.resource_name:
                            resource = f"{resource}/{event.resource_name}"
                        if hasattr(event, 'subresource') and event.subresource:
                            resource = f"{resource}/{event.subresource}"

                        # Format event line
                        verb = event.verb if hasattr(event, 'verb') else 'unknown'
                        code = event.response_code if hasattr(event, 'response_code') else 0
                        source = event.source_ip if hasattr(event, 'source_ip') else 'unknown'

                        lines.append(f"   [{i}] {timestamp}")
                        lines.append(f"       {event.actor} {verb} {resource}")
                        lines.append(f"       Response: {code}, Source: {source}")

                        # Add namespace if present
                        if hasattr(event, 'namespace') and event.namespace:
                            lines.append(f"       Namespace: {event.namespace}")

                    if len(finding.events) > num_samples:
                        lines.append(f"   ... {len(finding.events) - num_samples} more events")

                lines.append("")

        # Summary of active findings
        if active_findings:
            lines.append(f"Active findings: {len(active_findings)}")

        # Display suppressed findings section
        if suppressed_findings:
            lines.append("\n" + "=" * 80)
            lines.append("🔇 SUPPRESSED FINDINGS (Legitimate Activity)")
            lines.append("=" * 80)
            lines.append("\nThe following findings match legitimate operator behavior patterns:")
            lines.append(f"\nSuppressed: {len(suppressed_findings)} finding(s)\n")

            for idx, finding in enumerate(suppressed_findings, 1):
                # Show reason for suppression
                suppress_reason = finding.metadata.get('suppress_reason', 'Unknown reason')
                behavior_pattern = finding.metadata.get('behavior_pattern', 'unknown')

                lines.append(f"{idx}. {finding.description}")
                lines.append(f"   Actor: {finding.actor}")
                lines.append(f"   Pattern: {behavior_pattern}")
                lines.append(f"   ✓ Suppressed: {suppress_reason}")

                # Show brief metadata
                if hasattr(finding, 'count') and finding.count > 1:
                    lines.append(f"   Count: {finding.count}")

                lines.append("")

        # Overall summary
        lines.append("=" * 80)
        lines.append(f"Total: {len(active_findings)} active, {len(suppressed_findings)} suppressed")

        return "\n".join(lines)

    @staticmethod
    def format_event_samples(events: List[Any], max_samples: int = 10) -> str:
        """
        Format sample audit log events as evidence.
        Shows representative samples grouped by response code.

        Args:
            events: List of Event objects
            max_samples: Maximum samples to show

        Returns:
            Formatted event samples with audit log details
        """
        if not events:
            return ""

        lines = []
        lines.append("\n" + "=" * 80)
        lines.append("AUDIT LOG EVIDENCE")
        lines.append("=" * 80)

        total = len(events)

        # If we have <= max_samples, show all
        if total <= max_samples:
            lines.append(f"\nShowing all {total} audit log entries:\n")
            sample_events = events
        else:
            # Group by response code for representative sampling
            by_code = {}
            for event in events:
                code = event.response_code if hasattr(event, 'response_code') else 0
                if code not in by_code:
                    by_code[code] = []
                by_code[code].append(event)

            # Sample from each response code group
            sample_events = []
            codes_shown = []

            # Prioritize showing different response codes (403, 200, 201, etc)
            for code in sorted(by_code.keys(), key=lambda c: (c != 403, c != 200, c)):
                group = by_code[code]
                # Take 2-3 samples from each code group
                samples_per_code = min(3, max(1, max_samples // len(by_code)))
                sample_events.extend(group[:samples_per_code])
                codes_shown.append((code, len(group)))

                if len(sample_events) >= max_samples:
                    sample_events = sample_events[:max_samples]
                    break

            lines.append(f"\nShowing {len(sample_events)} representative samples from {total} audit log entries:\n")

            # Show distribution
            dist_parts = [f"{count}×{code}" for code, count in codes_shown]
            lines.append(f"Response code distribution: {', '.join(dist_parts)}\n")

        # Format samples
        for i, event in enumerate(sample_events, 1):
            OutputFormatter._format_single_event(lines, event, i)

        if total > len(sample_events):
            lines.append(f"\n... {total - len(sample_events)} more audit log entries not shown")

        lines.append("=" * 80)
        return "\n".join(lines)

    @staticmethod
    def _format_single_event(lines: List[str], event: Any, index: int):
        """Format a single event's details."""
        lines.append(f"[{index}] " + "-" * 76)

        # Timestamp
        timestamp = event.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC') if event.timestamp else 'unknown'
        lines.append(f"Timestamp: {timestamp}")

        # Actor
        lines.append(f"Actor:     {event.actor}")

        # Action
        verb = event.verb if hasattr(event, 'verb') else 'unknown'
        lines.append(f"Action:    {verb}")

        # Resource
        resource = event.resource if hasattr(event, 'resource') else 'unknown'
        if hasattr(event, 'resource_name') and event.resource_name:
            resource = f"{resource}/{event.resource_name}"
        if hasattr(event, 'subresource') and event.subresource:
            resource = f"{resource}/{event.subresource}"
        lines.append(f"Resource:  {resource}")

        # Namespace
        if hasattr(event, 'namespace') and event.namespace:
            lines.append(f"Namespace: {event.namespace}")

        # Source IP
        source = event.source_ip if hasattr(event, 'source_ip') else 'unknown'
        lines.append(f"Source IP: {source}")

        # Response
        code = event.response_code if hasattr(event, 'response_code') else 0
        lines.append(f"Response:  {code}")

        # User Agent
        if hasattr(event, 'user_agent'):
            ua = event.user_agent[:60] + "..." if len(event.user_agent) > 60 else event.user_agent
            lines.append(f"UserAgent: {ua}")

        # Authorization decision
        if hasattr(event, 'authorization') and event.authorization:
            lines.append(f"AuthZ:     {event.authorization}")

        lines.append("")

    @staticmethod
    def format_summary(data: Dict[str, Any]) -> str:
        """
        Format as executive summary.

        Args:
            data: Dictionary with summary information

        Returns:
            Formatted summary string
        """
        lines = []
        lines.append("Summary:")
        lines.append("")

        for key, value in data.items():
            # Format key nicely
            display_key = key.replace('_', ' ').title()
            lines.append(f"  {display_key}: {value}")

        return "\n".join(lines)

    @staticmethod
    def format_json(data: Any, pretty: bool = True) -> str:
        """
        Format as JSON.

        Args:
            data: Data to serialize (dict, list, or object)
            pretty: Pretty print with indentation

        Returns:
            JSON string
        """
        # Convert objects to dicts
        if hasattr(data, '__dict__'):
            data = OutputFormatter._to_dict(data)
        elif isinstance(data, list):
            data = [OutputFormatter._to_dict(item) if hasattr(item, '__dict__') else item
                    for item in data]

        if pretty:
            return json.dumps(data, indent=2, default=str)
        else:
            return json.dumps(data, default=str)

    @staticmethod
    def _to_dict(obj: Any) -> Dict[str, Any]:
        """
        Convert object to dictionary for JSON serialization.

        Args:
            obj: Object to convert

        Returns:
            Dictionary representation
        """
        if isinstance(obj, dict):
            return obj

        result = {}
        for key, value in obj.__dict__.items():
            if key.startswith('_'):
                continue

            if isinstance(value, datetime):
                result[key] = value.isoformat()
            elif hasattr(value, '__dict__'):
                result[key] = OutputFormatter._to_dict(value)
            elif isinstance(value, list):
                result[key] = [OutputFormatter._to_dict(item) if hasattr(item, '__dict__') else item
                              for item in value]
            else:
                result[key] = value

        return result

    @staticmethod
    def _truncate(text: str, max_len: int) -> str:
        """
        Truncate text to maximum length.

        Args:
            text: Text to truncate
            max_len: Maximum length

        Returns:
            Truncated text with ellipsis if needed
        """
        if len(text) <= max_len:
            return text
        return text[:max_len-3] + '...'


def main():
    """CLI entry point for testing."""
    # Create sample data for demonstration
    class SampleEvent:
        def __init__(self):
            self.timestamp = datetime.now()
            self.actor = 'system:serviceaccount:openshift-operators:test-operator'
            self.verb = 'get'
            self.resource = 'secrets'
            self.resource_name = 'db-password'
            self.subresource = ''
            self.response_code = 200

    events = [SampleEvent() for _ in range(3)]

    print("Timeline Format:")
    print(OutputFormatter.format_timeline(events))

    print("\n" + "="*80 + "\n")

    print("JSON Format:")
    print(OutputFormatter.format_json(events[0]))


if __name__ == '__main__':
    main()
