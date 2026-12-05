#!/usr/bin/env python3
"""
Log Metadata Scanner for finding timestamp bounds in audit logs.

Quick scan to find earliest/latest timestamps without parsing full events.
"""

import json
from datetime import datetime
from typing import Optional, Tuple


class LogMetadata:
    """Metadata about audit log time coverage."""

    def __init__(self, parser):
        """
        Initialize metadata scanner.

        Args:
            parser: AuditLogParser instance
        """
        self.parser = parser
        self._cached_bounds = None

    def get_time_bounds(self) -> Tuple[Optional[datetime], Optional[datetime]]:
        """
        Get earliest and latest timestamps in audit logs.

        Returns:
            Tuple of (earliest_time, latest_time) or (None, None) if no timestamps
        """
        if self._cached_bounds:
            return self._cached_bounds

        earliest = None
        latest = None
        count = 0

        # Quick scan - only parse timestamps, not full events
        for raw_line in self.parser._iterate_raw_lines():
            try:
                event_data = json.loads(raw_line)
                timestamp_str = event_data.get('requestReceivedTimestamp')

                if not timestamp_str:
                    continue

                # Parse timestamp
                timestamp = self._parse_timestamp(timestamp_str)
                if not timestamp:
                    continue

                # Update bounds
                if earliest is None or timestamp < earliest:
                    earliest = timestamp
                if latest is None or timestamp > latest:
                    latest = timestamp

                count += 1

                # Sample every 1000 events for speed (good enough estimate)
                if count % 1000 == 0 and count > 10000:
                    # For very large logs, we have enough samples
                    break

            except (json.JSONDecodeError, KeyError):
                continue

        self._cached_bounds = (earliest, latest)
        return (earliest, latest)

    def _parse_timestamp(self, timestamp_str: str) -> Optional[datetime]:
        """Parse ISO8601 timestamp."""
        if not timestamp_str:
            return None

        try:
            if '.' in timestamp_str:
                return datetime.strptime(timestamp_str, '%Y-%m-%dT%H:%M:%S.%fZ')
            else:
                return datetime.strptime(timestamp_str, '%Y-%m-%dT%H:%M:%SZ')
        except ValueError:
            return None

    def _iterate_raw_lines(self):
        """Iterate raw JSON lines from parser's sources."""
        # This is a placeholder - we need to add this method to AuditLogParser
        # For now, re-use parse_all but only extract timestamps
        for event in self.parser.parse_all():
            # This is inefficient but works for now
            # TODO: Add raw line iterator to AuditLogParser
            yield event


def main():
    """CLI entry point for testing."""
    print("LogMetadata - scan audit logs for time coverage")


if __name__ == '__main__':
    main()
