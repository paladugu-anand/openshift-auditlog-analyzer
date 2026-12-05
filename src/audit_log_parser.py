#!/usr/bin/env python3
"""
Audit Log Parser for OpenShift/Kubernetes audit logs.

Parses audit events from must-gather archives containing:
- kube-apiserver
- openshift-apiserver
- oauth-apiserver
- oauth-server
"""

import json
import gzip
import os
from datetime import datetime
from typing import Generator, Optional, Dict, Any
from pathlib import Path


class Event:
    """Represents a single audit event."""

    def __init__(self, raw_event: Dict[str, Any]):
        """
        Initialize Event from parsed JSON.

        Args:
            raw_event: Dictionary containing audit event fields
        """
        self.raw = raw_event

        # Extract user information
        user = raw_event.get('user', {})
        self.actor = user.get('username', 'unknown')

        # Extract impersonation information
        impersonated_user = raw_event.get('impersonatedUser', {})
        self.impersonated_user = impersonated_user.get('username') if impersonated_user else None
        self.impersonated_groups = impersonated_user.get('groups', []) if impersonated_user else []
        self.is_impersonation = bool(self.impersonated_user)

        # Extract action
        self.verb = raw_event.get('verb', 'unknown')

        # Extract object reference
        obj_ref = raw_event.get('objectRef', {})
        self.resource = obj_ref.get('resource', 'unknown')
        self.resource_name = obj_ref.get('name', '')
        self.namespace = obj_ref.get('namespace', '')
        self.subresource = obj_ref.get('subresource', '')

        # Extract source information
        source_ips = raw_event.get('sourceIPs', [])
        self.source_ip = source_ips[0] if source_ips else 'unknown'

        # Extract client information
        self.user_agent = raw_event.get('userAgent', 'unknown')

        # Extract response status
        response_status = raw_event.get('responseStatus', {})
        self.response_code = response_status.get('code', 0)

        # Extract timestamp
        timestamp_str = raw_event.get('requestReceivedTimestamp', '')
        self.timestamp = self._parse_timestamp(timestamp_str)

        # Extract authorization decision
        annotations = raw_event.get('annotations', {})
        self.authorization = annotations.get('authorization.k8s.io/decision', 'unknown')

        # Extract stage and audit ID
        self.stage = raw_event.get('stage', 'unknown')
        self.audit_id = raw_event.get('auditID', 'unknown')

    def _parse_timestamp(self, timestamp_str: str) -> Optional[datetime]:
        """
        Parse ISO8601 timestamp string.

        Args:
            timestamp_str: ISO8601 formatted timestamp

        Returns:
            datetime object or None if parsing fails
        """
        if not timestamp_str:
            return None

        try:
            # Handle both with and without microseconds
            if '.' in timestamp_str:
                return datetime.strptime(timestamp_str, '%Y-%m-%dT%H:%M:%S.%fZ')
            else:
                return datetime.strptime(timestamp_str, '%Y-%m-%dT%H:%M:%SZ')
        except ValueError:
            return None

    def __repr__(self):
        """String representation for debugging."""
        return (f"Event(actor={self.actor}, verb={self.verb}, "
                f"resource={self.resource}, code={self.response_code})")


class AuditLogParser:
    """Parser for OpenShift/Kubernetes audit logs."""

    # Audit log sources to scan
    AUDIT_SOURCES = [
        'kube-apiserver',
        'openshift-apiserver',
        'oauth-apiserver',
        'oauth-server'
    ]

    def __init__(self, base_path: str):
        """
        Initialize parser with base path.

        Args:
            base_path: Path to must-gather root or any subdirectory
        """
        self.base_path = Path(base_path)
        self.audit_logs_dir = self._find_audit_logs_dir()

    def _find_audit_logs_dir(self) -> Optional[Path]:
        """
        Find audit_logs directory starting from base_path.

        Searches upward and downward from base_path to locate audit_logs/.

        Returns:
            Path to audit_logs directory or None if not found
        """
        # Check if base_path itself is audit_logs
        if self.base_path.name == 'audit_logs':
            return self.base_path

        # Check subdirectories
        audit_logs = self.base_path / 'audit_logs'
        if audit_logs.exists() and audit_logs.is_dir():
            return audit_logs

        # Traverse subdirectories to find audit_logs
        for root, dirs, _ in os.walk(self.base_path):
            if 'audit_logs' in dirs:
                return Path(root) / 'audit_logs'

        # Check parent directories
        current = self.base_path
        for _ in range(5):  # Check up to 5 levels up
            current = current.parent
            audit_logs = current / 'audit_logs'
            if audit_logs.exists() and audit_logs.is_dir():
                return audit_logs

        return None

    def _find_log_files(self) -> Generator[Path, None, None]:
        """
        Find all audit log files in the audit_logs directory.

        Yields:
            Path objects for each audit log file
        """
        if not self.audit_logs_dir:
            return

        for source in self.AUDIT_SOURCES:
            source_dir = self.audit_logs_dir / source
            if not source_dir.exists():
                continue

            # Recursively find .log and .log.gz files
            for root, _, files in os.walk(source_dir):
                for filename in files:
                    # Skip listing files
                    if 'listing' in filename:
                        continue

                    # Only process .log and .log.gz files
                    if filename.endswith('.log') or filename.endswith('.log.gz'):
                        yield Path(root) / filename

    def parse_file(self, file_path: Path) -> Generator[Event, None, None]:
        """
        Parse a single audit log file.

        Args:
            file_path: Path to audit log file

        Yields:
            Event objects
        """
        try:
            # Handle gzipped files
            if file_path.suffix == '.gz':
                file_obj = gzip.open(file_path, 'rt', encoding='utf-8')
            else:
                file_obj = open(file_path, 'r', encoding='utf-8')

            with file_obj as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue

                    event = self.parse_event(line)
                    if event:
                        yield event
                    # Skip malformed JSON silently

        except Exception as e:
            # Log error but continue processing other files
            print(f"Error reading {file_path}: {e}", flush=True)

    def parse_event(self, json_line: str) -> Optional[Event]:
        """
        Parse a single JSON event line.

        Args:
            json_line: JSON string containing audit event

        Returns:
            Event object or None if parsing fails
        """
        try:
            raw_event = json.loads(json_line)

            # Verify it's an audit event
            if raw_event.get('kind') != 'Event':
                return None

            return Event(raw_event)

        except (json.JSONDecodeError, KeyError):
            # Skip malformed JSON
            return None

    def parse_all(self) -> Generator[Event, None, None]:
        """
        Parse all audit log files found in audit_logs directory.

        Yields:
            Event objects from all audit log files
        """
        if not self.audit_logs_dir:
            raise FileNotFoundError(
                f"Could not find audit_logs directory in or near {self.base_path}"
            )

        for log_file in self._find_log_files():
            yield from self.parse_file(log_file)


def main():
    """CLI entry point for testing."""
    import sys

    if len(sys.argv) < 2:
        print("Usage: audit_log_parser.py <must-gather-path>")
        sys.exit(1)

    path = sys.argv[1]
    parser = AuditLogParser(path)

    count = 0
    for event in parser.parse_all():
        count += 1
        if count <= 5:
            print(f"{event.timestamp} | {event.actor} | {event.verb} | "
                  f"{event.resource}/{event.resource_name} | {event.response_code}")

    print(f"\nTotal events parsed: {count}")


if __name__ == '__main__':
    main()
