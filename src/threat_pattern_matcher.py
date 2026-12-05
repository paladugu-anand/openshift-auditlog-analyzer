#!/usr/bin/env python3
"""
Threat Pattern Matcher for detecting security threats in audit events.

Matches events against known threat patterns and generates findings.
"""

import sys
import os
from typing import List, Dict, Any, Optional
from datetime import datetime

# Add src to path for imports
sys.path.insert(0, os.path.dirname(__file__))
from config import Config
from ip_classifier import IPClassifier
from time_window_tracker import TimeWindowTracker, Burst


class Finding:
    """Represents a detected security threat."""

    def __init__(self, pattern: str, severity: str, description: str, actor: str):
        """
        Initialize finding.

        Args:
            pattern: Pattern name that triggered
            severity: Severity level (critical/high/medium/low)
            description: Human-readable description
            actor: Actor involved in the finding
        """
        self.pattern = pattern
        self.severity = severity
        self.description = description
        self.actor = actor
        self.count = 0
        self.events: List[Any] = []
        self.metadata: Dict[str, Any] = {}

    def __repr__(self):
        """String representation for debugging."""
        return (f"Finding(pattern={self.pattern}, severity={self.severity}, "
                f"actor={self.actor}, count={self.count})")


class ThreatPatternMatcher:
    """Matcher for threat patterns in audit events."""

    def __init__(self, config: Optional[Config] = None):
        """
        Initialize threat pattern matcher.

        Args:
            config: Optional Config instance (uses default if not provided)
        """
        self.config = config or Config()
        self.ip_classifier = IPClassifier()

    def match_all(self, events: List[Any]) -> List[Finding]:
        """
        Match all threat patterns against events.

        Args:
            events: List of Event objects

        Returns:
            List of Finding objects
        """
        findings = []

        # Critical patterns
        findings.extend(self._match_external_ip_secrets(events))
        findings.extend(self._match_clusterrolebinding_creation(events))
        findings.extend(self._match_pods_exec_external(events))

        # High severity patterns
        findings.extend(self._match_secret_enumeration(events))
        findings.extend(self._match_reconnaissance(events))
        findings.extend(self._match_rbac_probe(events))
        findings.extend(self._match_anonymous_burst(events))

        # Medium severity patterns
        findings.extend(self._match_pods_exec_internal(events))

        # Sort by severity then count
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        findings.sort(key=lambda f: (severity_order.get(f.severity, 4), -f.count))

        return findings

    def match_pattern(self, pattern: str, events: List[Any]) -> List[Finding]:
        """
        Match specific pattern against events.

        Args:
            pattern: Pattern name to match
            events: List of Event objects

        Returns:
            List of Finding objects
        """
        pattern_methods = {
            'external_ip_secrets': self._match_external_ip_secrets,
            'clusterrolebinding_creation': self._match_clusterrolebinding_creation,
            'pods_exec_external': self._match_pods_exec_external,
            'secret_enumeration': self._match_secret_enumeration,
            'reconnaissance': self._match_reconnaissance,
            'rbac_probe': self._match_rbac_probe,
            'anonymous_burst': self._match_anonymous_burst,
            'pods_exec_internal': self._match_pods_exec_internal,
        }

        method = pattern_methods.get(pattern)
        if method:
            return method(events)
        else:
            return []

    def _match_external_ip_secrets(self, events: List[Any]) -> List[Finding]:
        """Match external IP accessing secrets (CRITICAL)."""
        findings = []
        severity = self.config.get_severity('external_ip_secrets')

        # Group by actor
        actor_events: Dict[str, List[Any]] = {}

        for event in events:
            # Filter: secrets resource, external IP
            if event.resource != 'secrets':
                continue

            if event.source_ip == 'unknown':
                continue

            try:
                if self.ip_classifier.classify(event.source_ip) != 'external':
                    continue
            except ValueError:
                continue

            if event.actor not in actor_events:
                actor_events[event.actor] = []
            actor_events[event.actor].append(event)

        # Create findings
        for actor, actor_event_list in actor_events.items():
            finding = Finding(
                pattern='external_ip_secrets',
                severity=severity,
                description='External IP accessing secrets',
                actor=actor
            )
            finding.count = len(actor_event_list)
            finding.events = actor_event_list
            finding.metadata['external_ips'] = list(set(e.source_ip for e in actor_event_list))
            findings.append(finding)

        return findings

    def _match_clusterrolebinding_creation(self, events: List[Any]) -> List[Finding]:
        """Match ClusterRoleBinding creation (CRITICAL)."""
        findings = []
        severity = self.config.get_severity('clusterrolebinding_creation')

        # Group by actor
        actor_events: Dict[str, List[Any]] = {}

        for event in events:
            # Filter: clusterrolebindings resource, create verb
            if event.resource != 'clusterrolebindings':
                continue
            if event.verb != 'create':
                continue

            if event.actor not in actor_events:
                actor_events[event.actor] = []
            actor_events[event.actor].append(event)

        # Create findings
        for actor, actor_event_list in actor_events.items():
            finding = Finding(
                pattern='clusterrolebinding_creation',
                severity=severity,
                description='ClusterRoleBinding creation',
                actor=actor
            )
            finding.count = len(actor_event_list)
            finding.events = actor_event_list
            finding.metadata['created_bindings'] = [e.resource_name for e in actor_event_list if e.resource_name]
            findings.append(finding)

        return findings

    def _match_pods_exec_external(self, events: List[Any]) -> List[Finding]:
        """Match pods/exec from external IP (CRITICAL)."""
        findings = []
        severity = self.config.get_severity('pods_exec_external')

        # Group by actor
        actor_events: Dict[str, List[Any]] = {}

        for event in events:
            # Filter: pods resource, exec subresource, external IP
            if event.resource != 'pods':
                continue
            if event.subresource not in ['exec', 'attach']:
                continue

            if event.source_ip == 'unknown':
                continue

            try:
                if self.ip_classifier.classify(event.source_ip) != 'external':
                    continue
            except ValueError:
                continue

            if event.actor not in actor_events:
                actor_events[event.actor] = []
            actor_events[event.actor].append(event)

        # Create findings
        for actor, actor_event_list in actor_events.items():
            finding = Finding(
                pattern='pods_exec_external',
                severity=severity,
                description=f'pods/exec or pods/attach from external IP',
                actor=actor
            )
            finding.count = len(actor_event_list)
            finding.events = actor_event_list
            finding.metadata['external_ips'] = list(set(e.source_ip for e in actor_event_list))
            findings.append(finding)

        return findings

    def _match_secret_enumeration(self, events: List[Any]) -> List[Finding]:
        """Match secret enumeration (HIGH)."""
        findings = []
        severity = self.config.get_severity('secret_enumeration')
        threshold_count, threshold_seconds = self.config.get_threshold('secret_enumeration')

        # Filter to secrets only
        secret_events = [e for e in events if e.resource == 'secrets' and e.verb in ['get', 'list']]

        # Detect bursts
        tracker = TimeWindowTracker(threshold_seconds)
        bursts = tracker.detect_bursts(secret_events, threshold=threshold_count, resource_filter='secrets')

        # Create findings from bursts
        for burst in bursts:
            finding = Finding(
                pattern='secret_enumeration',
                severity=severity,
                description=f'Secret enumeration detected',
                actor=burst.actor
            )
            finding.count = burst.count
            finding.events = burst.events
            finding.metadata['threshold'] = f'{threshold_count} in {threshold_seconds}s'
            finding.metadata['window'] = f'{burst.window_start} - {burst.window_end}'

            # Count unique secrets accessed
            unique_secrets = set(e.resource_name for e in burst.events if e.resource_name)
            finding.metadata['unique_secrets'] = len(unique_secrets)

            findings.append(finding)

        return findings

    def _match_reconnaissance(self, events: List[Any]) -> List[Finding]:
        """Match reconnaissance (403 bursts) (HIGH)."""
        findings = []
        severity = self.config.get_severity('reconnaissance')
        threshold_count, threshold_seconds = self.config.get_threshold('reconnaissance')

        # Filter to 403 responses only
        forbidden_events = [e for e in events if e.response_code == 403]

        # Detect bursts
        tracker = TimeWindowTracker(threshold_seconds)
        bursts = tracker.detect_bursts(forbidden_events, threshold=threshold_count)

        # Create findings from bursts
        for burst in bursts:
            finding = Finding(
                pattern='reconnaissance',
                severity=severity,
                description='Permission reconnaissance (403 burst)',
                actor=burst.actor
            )
            finding.count = burst.count
            finding.events = burst.events
            finding.metadata['threshold'] = f'{threshold_count} in {threshold_seconds}s'
            finding.metadata['window'] = f'{burst.window_start} - {burst.window_end}'

            # Count resources probed
            resources_probed = {}
            for e in burst.events:
                resources_probed[e.resource] = resources_probed.get(e.resource, 0) + 1
            finding.metadata['resources_probed'] = resources_probed

            findings.append(finding)

        return findings

    def _match_rbac_probe(self, events: List[Any]) -> List[Finding]:
        """Match RBAC resource probing (HIGH)."""
        findings = []
        severity = self.config.get_severity('rbac_probe')
        threshold_count, threshold_seconds = self.config.get_threshold('rbac_probe')

        # Filter to RBAC resources with 403
        rbac_resources = ['roles', 'rolebindings', 'clusterroles', 'clusterrolebindings']
        rbac_events = [e for e in events
                       if e.resource in rbac_resources and e.response_code == 403]

        # Detect bursts
        tracker = TimeWindowTracker(threshold_seconds)
        bursts = tracker.detect_bursts(rbac_events, threshold=threshold_count)

        # Create findings from bursts
        for burst in bursts:
            finding = Finding(
                pattern='rbac_probe',
                severity=severity,
                description='RBAC reconnaissance (403 on RBAC resources)',
                actor=burst.actor
            )
            finding.count = burst.count
            finding.events = burst.events
            finding.metadata['threshold'] = f'{threshold_count} in {threshold_seconds}s'
            finding.metadata['window'] = f'{burst.window_start} - {burst.window_end}'
            findings.append(finding)

        return findings

    def _match_anonymous_burst(self, events: List[Any]) -> List[Finding]:
        """Match anonymous request bursts (HIGH)."""
        findings = []
        severity = self.config.get_severity('anonymous_burst')
        threshold_count, threshold_seconds = self.config.get_threshold('anonymous_burst')

        # Filter to anonymous requests
        anon_events = [e for e in events if 'anonymous' in e.actor.lower()]

        # Detect bursts
        tracker = TimeWindowTracker(threshold_seconds)
        bursts = tracker.detect_bursts(anon_events, threshold=threshold_count)

        # Create findings from bursts
        for burst in bursts:
            finding = Finding(
                pattern='anonymous_burst',
                severity=severity,
                description='Anonymous request burst',
                actor=burst.actor
            )
            finding.count = burst.count
            finding.events = burst.events
            finding.metadata['threshold'] = f'{threshold_count} in {threshold_seconds}s'
            finding.metadata['window'] = f'{burst.window_start} - {burst.window_end}'

            # Check if from external IP
            external_count = 0
            for e in burst.events:
                if e.source_ip != 'unknown':
                    try:
                        if self.ip_classifier.classify(e.source_ip) == 'external':
                            external_count += 1
                    except ValueError:
                        pass

            if external_count > 0:
                finding.metadata['external_requests'] = external_count

            findings.append(finding)

        return findings

    def _match_pods_exec_internal(self, events: List[Any]) -> List[Finding]:
        """Match pods/exec from internal IP (MEDIUM)."""
        findings = []
        severity = self.config.get_severity('pods_exec_internal')

        # Group by actor
        actor_events: Dict[str, List[Any]] = {}

        for event in events:
            # Filter: pods resource, exec subresource, internal IP
            if event.resource != 'pods':
                continue
            if event.subresource not in ['exec', 'attach']:
                continue

            if event.source_ip == 'unknown':
                continue

            try:
                if self.ip_classifier.classify(event.source_ip) != 'internal':
                    continue
            except ValueError:
                continue

            if event.actor not in actor_events:
                actor_events[event.actor] = []
            actor_events[event.actor].append(event)

        # Create findings (only if significant count)
        for actor, actor_event_list in actor_events.items():
            # Only report if more than 1 exec (reduce noise)
            if len(actor_event_list) < 2:
                continue

            finding = Finding(
                pattern='pods_exec_internal',
                severity=severity,
                description=f'pods/exec or pods/attach from internal source',
                actor=actor
            )
            finding.count = len(actor_event_list)
            finding.events = actor_event_list
            findings.append(finding)

        return findings


def main():
    """CLI entry point for testing."""
    print("ThreatPatternMatcher - detects security threats in audit events")
    print("\nExample:")
    print("  matcher = ThreatPatternMatcher()")
    print("  findings = matcher.match_all(events)")
    print("  for finding in findings:")
    print("      print(f'{finding.severity}: {finding.description}')")


if __name__ == '__main__':
    main()
