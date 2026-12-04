#!/usr/bin/env python3
"""
Unit tests for AuditLogParser.
"""

import sys
import os
import json
import tempfile
import gzip
from pathlib import Path

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from audit_log_parser import AuditLogParser, Event


def test_parse_event():
    """Test parsing a single valid event."""
    event_json = '''
    {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": "test-audit-id",
        "stage": "ResponseComplete",
        "requestURI": "/api/v1/namespaces/production/secrets/db-password",
        "verb": "get",
        "user": {
            "username": "admin",
            "uid": "admin-uid",
            "groups": ["system:masters"]
        },
        "sourceIPs": ["10.0.2.3"],
        "userAgent": "kubectl/v1.31.0",
        "objectRef": {
            "resource": "secrets",
            "namespace": "production",
            "name": "db-password",
            "apiVersion": "v1"
        },
        "responseStatus": {
            "code": 200
        },
        "requestReceivedTimestamp": "2026-12-04T14:23:45.123456Z",
        "annotations": {
            "authorization.k8s.io/decision": "allow"
        }
    }
    '''

    parser = AuditLogParser('.')
    event = parser.parse_event(event_json.strip())

    assert event is not None
    assert event.actor == 'admin'
    assert event.verb == 'get'
    assert event.resource == 'secrets'
    assert event.resource_name == 'db-password'
    assert event.namespace == 'production'
    assert event.source_ip == '10.0.2.3'
    assert event.response_code == 200
    assert event.authorization == 'allow'
    print("✓ test_parse_event passed")


def test_parse_malformed_json():
    """Test that malformed JSON is skipped gracefully."""
    parser = AuditLogParser('.')
    event = parser.parse_event('{ invalid json }')

    assert event is None
    print("✓ test_parse_malformed_json passed")


def test_parse_non_event():
    """Test that non-Event kind is skipped."""
    parser = AuditLogParser('.')
    event = parser.parse_event('{"kind": "List", "items": []}')

    assert event is None
    print("✓ test_parse_non_event passed")


def test_find_audit_logs_dir():
    """Test finding audit_logs directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create must-gather structure
        audit_logs_dir = Path(tmpdir) / 'must-gather.local.123' / 'audit_logs'
        audit_logs_dir.mkdir(parents=True)

        # Test from must-gather root
        parser = AuditLogParser(tmpdir)
        assert parser.audit_logs_dir == audit_logs_dir

        # Test from audit_logs directory itself
        parser = AuditLogParser(str(audit_logs_dir))
        assert parser.audit_logs_dir == audit_logs_dir

    print("✓ test_find_audit_logs_dir passed")


def test_parse_gzipped_file():
    """Test parsing gzipped audit log file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create must-gather structure
        audit_logs_dir = Path(tmpdir) / 'audit_logs' / 'kube-apiserver' / 'node1'
        audit_logs_dir.mkdir(parents=True)

        # Create gzipped audit log
        log_file = audit_logs_dir / 'audit.log.gz'
        event_json = {
            "kind": "Event",
            "apiVersion": "audit.k8s.io/v1",
            "verb": "get",
            "user": {"username": "test-user"},
            "sourceIPs": ["10.0.0.1"],
            "objectRef": {"resource": "pods"},
            "responseStatus": {"code": 200},
            "requestReceivedTimestamp": "2026-12-04T12:00:00Z"
        }

        with gzip.open(log_file, 'wt', encoding='utf-8') as f:
            f.write(json.dumps(event_json) + '\n')

        # Parse
        parser = AuditLogParser(tmpdir)
        events = list(parser.parse_all())

        assert len(events) == 1
        assert events[0].actor == 'test-user'
        assert events[0].verb == 'get'

    print("✓ test_parse_gzipped_file passed")


def test_skip_listing_files():
    """Test that listing files are skipped."""
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_logs_dir = Path(tmpdir) / 'audit_logs' / 'kube-apiserver'
        audit_logs_dir.mkdir(parents=True)

        # Create listing file
        listing_file = audit_logs_dir / 'kube-apiserver.audit_logs_listing'
        listing_file.write_text('metadata')

        # Create valid log file
        log_file = audit_logs_dir / 'audit.log'
        event_json = {
            "kind": "Event",
            "apiVersion": "audit.k8s.io/v1",
            "verb": "list",
            "user": {"username": "admin"},
            "sourceIPs": ["10.0.0.1"],
            "objectRef": {"resource": "namespaces"},
            "responseStatus": {"code": 200},
            "requestReceivedTimestamp": "2026-12-04T12:00:00Z"
        }
        log_file.write_text(json.dumps(event_json) + '\n')

        # Parse
        parser = AuditLogParser(tmpdir)
        events = list(parser.parse_all())

        # Only the .log file should be parsed, not the listing
        assert len(events) == 1
        assert events[0].verb == 'list'

    print("✓ test_skip_listing_files passed")


def test_parse_multiple_sources():
    """Test parsing from multiple audit sources."""
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_logs_dir = Path(tmpdir) / 'audit_logs'

        # Create logs for different sources
        sources = ['kube-apiserver', 'openshift-apiserver', 'oauth-apiserver', 'oauth-server']
        for source in sources:
            source_dir = audit_logs_dir / source / 'node1'
            source_dir.mkdir(parents=True)

            log_file = source_dir / 'audit.log'
            event_json = {
                "kind": "Event",
                "apiVersion": "audit.k8s.io/v1",
                "verb": "get",
                "user": {"username": f"{source}-user"},
                "sourceIPs": ["10.0.0.1"],
                "objectRef": {"resource": "test"},
                "responseStatus": {"code": 200},
                "requestReceivedTimestamp": "2026-12-04T12:00:00Z"
            }
            log_file.write_text(json.dumps(event_json) + '\n')

        # Parse
        parser = AuditLogParser(tmpdir)
        events = list(parser.parse_all())

        # Should have 4 events, one from each source
        assert len(events) == 4
        actors = {e.actor for e in events}
        expected_actors = {f"{s}-user" for s in sources}
        assert actors == expected_actors

    print("✓ test_parse_multiple_sources passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning AuditLogParser tests...\n")

    test_parse_event()
    test_parse_malformed_json()
    test_parse_non_event()
    test_find_audit_logs_dir()
    test_parse_gzipped_file()
    test_skip_listing_files()
    test_parse_multiple_sources()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
