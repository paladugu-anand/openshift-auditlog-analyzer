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

        # Group by severity
        by_severity = {}
        for finding in findings:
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
                lines.append(f"{idx}. {finding.description}")
                lines.append(f"   Actor: {finding.actor}")

                if hasattr(finding, 'count') and finding.count > 1:
                    lines.append(f"   Count: {finding.count}")

                # Display sample events
                if hasattr(finding, 'events') and finding.events:
                    sample = finding.events[0]

                    if hasattr(sample, 'resource'):
                        resource = sample.resource
                        if hasattr(sample, 'resource_name') and sample.resource_name:
                            resource = f"{resource}/{sample.resource_name}"
                        lines.append(f"   Resource: {resource}")

                    if hasattr(sample, 'source_ip'):
                        lines.append(f"   Source: {sample.source_ip}")

                    if hasattr(sample, 'timestamp') and sample.timestamp:
                        lines.append(f"   Time: {sample.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")

                    if hasattr(sample, 'response_code'):
                        lines.append(f"   Response: {sample.response_code}")

                # Display metadata
                if hasattr(finding, 'metadata') and finding.metadata:
                    for key, value in finding.metadata.items():
                        lines.append(f"   {key}: {value}")

                lines.append("")

        # Summary
        lines.append(f"Total findings: {len(findings)}")

        return "\n".join(lines)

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
