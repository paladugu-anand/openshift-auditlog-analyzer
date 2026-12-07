#!/usr/bin/env python3
"""
Streaming Threat Detector for processing large audit logs without loading all events into memory.

Maintains sliding time windows per actor for velocity-based patterns.
"""

import sys
import os
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from collections import defaultdict, deque

sys.path.insert(0, os.path.dirname(__file__))
from config import Config
from ip_classifier import IPClassifier
from resource_classifier import ResourceClassifier
from threat_pattern_matcher import Finding
from behavior_analyzer import BehaviorAnalyzer
from behavior_metrics import BehaviorMetrics


class ActorWindow:
    """Sliding time window for a single actor's recent events."""

    def __init__(self, window_seconds: int = 300, max_events: int = 1000):
        """
        Initialize actor window.

        Args:
            window_seconds: Time window to maintain (default 5 min)
            max_events: Max events to keep (safety limit)
        """
        self.window_seconds = window_seconds
        self.max_events = max_events
        self.events = deque(maxlen=max_events)

    def add_event(self, event):
        """Add event and expire old ones."""
        self.events.append(event)
        self._expire_old_events()

    def _expire_old_events(self):
        """Remove events older than window."""
        if not self.events:
            return

        # Get cutoff time from most recent event
        latest = self.events[-1].timestamp
        cutoff = latest - timedelta(seconds=self.window_seconds)

        # Remove old events from left
        while self.events and self.events[0].timestamp < cutoff:
            self.events.popleft()

    def get_recent_events(self, seconds: int = None):
        """Get events within specified seconds (or all if None)."""
        if seconds is None:
            return list(self.events)

        if not self.events:
            return []

        cutoff = self.events[-1].timestamp - timedelta(seconds=seconds)
        return [e for e in self.events if e.timestamp >= cutoff]

    def count_recent(self, seconds: int) -> int:
        """Count events within specified seconds."""
        return len(self.get_recent_events(seconds))


class StreamingThreatDetector:
    """Streaming threat detector with minimal memory footprint."""

    def __init__(self, config: Optional[Config] = None, enabled_patterns: Optional[set] = None):
        """
        Initialize streaming detector.

        Args:
            config: Optional Config instance
            enabled_patterns: Optional set of pattern names to check.
                            If None, all patterns are enabled.
        """
        self.config = config or Config()
        self.ip_classifier = IPClassifier()
        self.enabled_patterns = enabled_patterns  # None = all patterns enabled

        # Windowed state for velocity patterns
        self.actor_windows = defaultdict(lambda: ActorWindow(window_seconds=300))
        self.findings = []

        # Lightweight behavioral metrics (tracked during first pass)
        self.actor_metrics = defaultdict(BehaviorMetrics)

        # Track log window boundaries
        self.log_start = None
        self.log_end = None

        # Counters for deduplication
        self.finding_keys = set()

    def _is_pattern_enabled(self, pattern_name: str) -> bool:
        """Check if a pattern should be checked."""
        if self.enabled_patterns is None:
            return True  # All patterns enabled
        return pattern_name in self.enabled_patterns

    def process_event(self, event) -> List[Finding]:
        """
        Process single event and return any new findings.

        Args:
            event: Single Event object

        Returns:
            List of new Finding objects
        """
        new_findings = []

        # Track log window boundaries
        if event.timestamp:
            if self.log_start is None or event.timestamp < self.log_start:
                self.log_start = event.timestamp
            if self.log_end is None or event.timestamp > self.log_end:
                self.log_end = event.timestamp

        # Add to actor's window (for velocity detection)
        self.actor_windows[event.actor].add_event(event)

        # Track lightweight behavioral metrics
        self.actor_metrics[event.actor].add_event(event)

        # Check per-event patterns (only if enabled)
        if self._is_pattern_enabled('external_ip_secrets'):
            new_findings.extend(self._check_external_ip_secrets(event))
        if self._is_pattern_enabled('clusterrolebinding_creation'):
            new_findings.extend(self._check_clusterrolebinding_creation(event))
        if self._is_pattern_enabled('pods_exec_external'):
            new_findings.extend(self._check_pods_exec_external(event))
        if self._is_pattern_enabled('pods_exec_internal'):
            new_findings.extend(self._check_pods_exec_internal(event))

        # Check impersonation patterns (only if enabled)
        if self._is_pattern_enabled('impersonation_external_ip'):
            new_findings.extend(self._check_impersonation_external_ip(event))
        if self._is_pattern_enabled('unusual_impersonation'):
            new_findings.extend(self._check_unusual_impersonation(event))
        if self._is_pattern_enabled('impersonation_sensitive_action'):
            new_findings.extend(self._check_impersonation_sensitive_action(event))

        # Check velocity patterns (only if enabled)
        if self._is_pattern_enabled('secret_enumeration'):
            new_findings.extend(self._check_secret_enumeration(event))
        if self._is_pattern_enabled('reconnaissance'):
            new_findings.extend(self._check_reconnaissance(event))
        if self._is_pattern_enabled('anonymous_burst'):
            new_findings.extend(self._check_anonymous_burst(event))
        if self._is_pattern_enabled('rbac_probe'):
            new_findings.extend(self._check_rbac_probe(event))
        if self._is_pattern_enabled('impersonation_burst'):
            new_findings.extend(self._check_impersonation_burst(event))

        # Accumulate events into existing findings or add new ones
        for finding in new_findings:
            key = (finding.pattern, finding.actor, finding.metadata.get('resource'))
            if key in self.finding_keys:
                # Finding already exists - accumulate events
                existing = next(f for f in self.findings if
                              (f.pattern, f.actor, f.metadata.get('resource')) == key)
                existing.count += finding.count
                if hasattr(existing, 'events') and hasattr(finding, 'events'):
                    existing.events.extend(finding.events)
            else:
                # New finding - add it
                self.finding_keys.add(key)
                self.findings.append(finding)

        return new_findings

    def apply_behavioral_analysis(self, parser):
        """
        Apply behavioral analysis in optimized second pass.

        Only analyzes actors that:
        1. Have findings AND
        2. Show patterns suggesting they might be legitimate (need analysis)

        Args:
            parser: AuditLogParser instance to re-stream events
        """
        if not self.log_start or not self.log_end:
            return

        # Optimization 1: Skip if no findings
        if not self.findings:
            print("No findings detected - skipping behavioral analysis", flush=True)
            return

        # Get unique actors with findings
        actors_with_findings = set(f.actor for f in self.findings)

        # Optimization 2: Filter to actors that need detailed analysis
        # Based on lightweight metrics collected during first pass
        actors_to_analyze = []
        for actor in actors_with_findings:
            metrics = self.actor_metrics.get(actor)
            if metrics and metrics.needs_detailed_analysis():
                actors_to_analyze.append(actor)

        if not actors_to_analyze:
            print("No actors need detailed behavioral analysis", flush=True)
            return

        print(f"Performing behavioral analysis on {len(actors_to_analyze)} actors "
              f"(out of {len(actors_with_findings)} with findings)...", flush=True)

        # Second pass: collect events only for actors that need analysis
        actor_events = defaultdict(list)

        for event in parser.parse_all():
            if event.actor in actors_to_analyze:
                actor_events[event.actor].append(event)

        # Analyze behavior for each actor
        behavior_analyzer = BehaviorAnalyzer()
        actor_behaviors = {}

        for actor in actors_to_analyze:
            if actor_events[actor]:
                behavior = behavior_analyzer.analyze_actor(
                    actor,
                    actor_events[actor],
                    self.log_start,
                    self.log_end
                )
                actor_behaviors[actor] = behavior

        # Apply behavioral analysis results to findings
        for finding in self.findings:
            behavior = actor_behaviors.get(finding.actor)
            if not behavior:
                # No detailed analysis done - use metrics for quick classification
                self._apply_metrics_based_classification(finding)
                continue

            # Store behavior classification in finding metadata
            finding.metadata['behavior_pattern'] = behavior.pattern
            finding.metadata['behavior_confidence'] = behavior.confidence

            # Apply suppression for legitimate patterns
            if behavior.suppress and self._should_suppress_finding(finding, behavior):
                finding.metadata['suppressed'] = True
                finding.metadata['suppress_reason'] = behavior.reason

            # Apply severity boost for suspicious patterns
            if behavior.severity_boost and not behavior.legitimate:
                finding.severity = behavior.severity_boost.lower()
                finding.description += f" [BEHAVIORAL ANALYSIS: {behavior.reason}]"

    def _apply_metrics_based_classification(self, finding):
        """
        Apply quick classification based on lightweight metrics.

        Used when actor doesn't need full behavioral analysis.
        """
        metrics = self.actor_metrics.get(finding.actor)
        if not metrics:
            return

        # High forbidden ratio = reconnaissance
        if metrics.get_forbidden_ratio() > 0.7:
            finding.metadata['behavior_pattern'] = 'reconnaissance'
            finding.metadata['behavior_confidence'] = 0.75
            # Don't suppress - this is suspicious

        # Many creates = possible install or escalation
        elif metrics.get_create_ratio() > 0.5:
            finding.metadata['behavior_pattern'] = 'creation_burst'
            finding.metadata['behavior_confidence'] = 0.70
            # Don't suppress - needs investigation

    def _should_suppress_finding(self, finding: Finding, behavior) -> bool:
        """
        Determine if finding should be suppressed based on behavior.

        Args:
            finding: Finding to check
            behavior: ActorBehavior analysis result

        Returns:
            True if finding should be suppressed
        """
        # Suppress reconciliation loop findings
        if behavior.pattern == 'reconciliation_loop':
            if finding.pattern in ['secret_enumeration', 'velocity_spike', 'reconnaissance']:
                return True

        # Suppress operator install findings
        if behavior.pattern == 'operator_install':
            if finding.pattern in ['secret_enumeration', 'velocity_spike']:
                return True

        # Suppress garbage collection findings
        if behavior.pattern == 'garbage_collection':
            return True

        # Don't suppress anything else
        return False

    def get_all_findings(self) -> List[Finding]:
        """Get all findings detected so far."""
        # Separate suppressed and active findings
        active_findings = [f for f in self.findings if not f.metadata.get('suppressed')]
        suppressed_findings = [f for f in self.findings if f.metadata.get('suppressed')]

        # Sort by severity then count
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        active_findings.sort(key=lambda f: (severity_order.get(f.severity, 4), -f.count))
        suppressed_findings.sort(key=lambda f: (severity_order.get(f.severity, 4), -f.count))

        # Return active findings first, then suppressed
        return active_findings + suppressed_findings

    # Per-event patterns (no state needed)

    def _check_external_ip_secrets(self, event) -> List[Finding]:
        """
        Check for external IP accessing resources.

        Despite the name 'external_ip_secrets' (kept for backward compatibility),
        this now checks ALL resources and categorizes by risk level.

        This provides comprehensive external IP monitoring as recommended by
        the accuracy comparison (jq found 503 events across all resources vs
        Python's original 102 events for secrets only).
        """
        if not event.source_ip or event.source_ip == 'unknown':
            return []

        # Check if source IP is external
        is_external = self.ip_classifier.classify(event.source_ip) == 'external'

        if not is_external:
            return []

        # Check for successful access (200) or forbidden (403)
        if event.response_code not in [200, 403]:
            return []

        # Categorize resource by risk level
        risk_level = ResourceClassifier.categorize(event.resource)

        # Only alert on CRITICAL, HIGH, and MEDIUM risk resources
        # (skip LOW risk resources like generic pods/list to reduce noise)
        if risk_level == 'LOW':
            return []

        # Set severity based on risk level
        severity_map = {
            'CRITICAL': 'critical',
            'HIGH': 'high',
            'MEDIUM': 'medium'
        }
        severity = severity_map.get(risk_level, 'medium')

        # Get risk description
        risk_desc = ResourceClassifier.get_risk_description(event.resource)

        finding = Finding(
            pattern='external_ip_secrets',  # Keep name for compatibility
            severity=severity,
            description=f'External IP {event.source_ip} accessing {risk_level} resource: {event.resource}',
            actor=event.actor
        )
        finding.count = 1
        finding.events = [event]
        finding.metadata = {
            'resource': event.resource,
            'resource_risk': risk_level,
            'risk_description': risk_desc,
            'ip': event.source_ip,
            'response_code': event.response_code
        }
        return [finding]

    def _check_clusterrolebinding_creation(self, event) -> List[Finding]:
        """
        Check for privilege escalation via role binding creation.

        Risk categorization:
        - ClusterRoleBinding by human → CRITICAL (cluster-wide privilege for human)
        - ClusterRoleBinding by SA → HIGH (cluster-wide, but often legitimate operators)
        - RoleBinding by human → HIGH (namespace privilege for human)
        - RoleBinding by SA → MEDIUM (namespace-scoped, often legitimate)
        """
        # Detect both ClusterRoleBinding and RoleBinding creation
        if event.resource not in ['clusterrolebindings', 'rolebindings']:
            return []

        if event.verb != 'create':
            return []

        if event.response_code != 201:
            return []

        # Determine if actor is human or service account
        is_human = self._is_human_actor(event.actor)

        # Categorize by scope and actor type
        if event.resource == 'clusterrolebindings':
            # Cluster-wide binding
            if is_human:
                severity = 'critical'
                risk_reason = 'Human actor granting cluster-wide permissions'
            else:
                severity = 'high'
                risk_reason = 'Cluster-wide binding (review if legitimate operator)'
            scope = 'cluster-wide'
            pattern = 'clusterrolebinding_creation'
        else:
            # Namespace-scoped binding
            if is_human:
                severity = 'high'
                risk_reason = 'Human actor granting namespace permissions'
            else:
                severity = 'medium'
                risk_reason = 'Namespace-scoped binding'
            scope = f'namespace: {event.namespace}' if event.namespace else 'unknown namespace'
            pattern = 'rolebinding_creation'

        finding = Finding(
            pattern=pattern,
            severity=severity,
            description=f'{event.actor} created {event.resource}',
            actor=event.actor
        )
        finding.count = 1
        finding.events = [event]
        finding.metadata = {
            'resource': event.resource,
            'resource_name': event.resource_name or 'unknown',
            'scope': scope,
            'is_human_actor': is_human,
            'risk_reason': risk_reason
        }
        return [finding]

    def _is_human_actor(self, actor: str) -> bool:
        """
        Determine if actor is a human user vs service account.

        ServiceAccounts: system:serviceaccount:namespace:name
        System components: system:kube-controller-manager, system:node:...
        Humans: kube:admin, user@company.com, john.doe
        """
        if not actor:
            return False

        # Service accounts
        if actor.startswith('system:serviceaccount:'):
            return False

        # System components (but not service accounts)
        if actor.startswith('system:'):
            return False

        # Everything else is likely human
        # Examples: kube:admin, user@company.com, admin, john-doe
        return True

    def _check_pods_exec_external(self, event) -> List[Finding]:
        """Check for pods/exec from external IP."""
        if event.subresource != 'exec':
            return []

        if not event.source_ip or event.source_ip == 'unknown':
            return []

        is_external = self.ip_classifier.classify(event.source_ip) == 'external'

        if not is_external:
            return []

        finding = Finding(
            pattern='pods_exec_external',
            severity='critical',
            description=f'Pod exec from external IP {event.source_ip}',
            actor=event.actor
        )
        finding.count = 1
        finding.events = [event]
        finding.metadata = {
            'pod': event.resource_name or 'unknown',
            'namespace': event.namespace,
            'ip': event.source_ip
        }
        return [finding]

    def _check_pods_exec_internal(self, event) -> List[Finding]:
        """Check for pods/exec from internal IP."""
        if event.subresource != 'exec':
            return []

        if not event.source_ip or event.source_ip == 'unknown':
            return []

        is_external = self.ip_classifier.classify(event.source_ip) == 'external'

        if is_external:
            return []

        finding = Finding(
            pattern='pods_exec_internal',
            severity='medium',
            description=f'Pod exec from internal IP',
            actor=event.actor
        )
        finding.count = 1
        finding.events = [event]
        finding.metadata = {
            'pod': event.resource_name or 'unknown',
            'namespace': event.namespace
        }
        return [finding]

    # Velocity patterns (using windowed state)

    def _check_secret_enumeration(self, event) -> List[Finding]:
        """Check for rapid secret access."""
        if 'secret' not in event.resource.lower():
            return []

        # Get recent secret accesses by this actor
        window = self.actor_windows[event.actor]
        recent_events = window.get_recent_events(seconds=300)  # 5 min

        secret_accesses = [
            e for e in recent_events
            if 'secret' in e.resource.lower()
        ]

        threshold_count, threshold_window = self.config.get_threshold('secret_enumeration')

        if len(secret_accesses) < threshold_count:
            return []

        finding = Finding(
            pattern='secret_enumeration',
            severity='high',
            description=f'{len(secret_accesses)} secret accesses in 5 minutes',
            actor=event.actor
        )
        finding.count = len(secret_accesses)
        finding.events = secret_accesses
        finding.metadata = {
            'threshold': threshold_count,
            'window': threshold_window
        }
        return [finding]

    def _check_reconnaissance(self, event) -> List[Finding]:
        """Check for 403 bursts (permission probing)."""
        if event.response_code != 403:
            return []

        window = self.actor_windows[event.actor]
        recent_events = window.get_recent_events(seconds=60)  # 1 min

        forbidden_events = [
            e for e in recent_events
            if e.response_code == 403
        ]

        threshold_count, threshold_window = self.config.get_threshold('reconnaissance')

        if len(forbidden_events) < threshold_count:
            return []

        finding = Finding(
            pattern='reconnaissance',
            severity='high',
            description=f'{len(forbidden_events)} failed permission checks in 1 minute',
            actor=event.actor
        )
        finding.count = len(forbidden_events)
        finding.events = forbidden_events
        finding.metadata = {
            'threshold': threshold_count,
            'window': threshold_window
        }
        return [finding]

    def _check_anonymous_burst(self, event) -> List[Finding]:
        """Check for anonymous request bursts."""
        if event.actor != 'system:anonymous':
            return []

        window = self.actor_windows[event.actor]
        recent_count = window.count_recent(seconds=60)

        threshold_count, threshold_window = self.config.get_threshold('anonymous_burst')

        if recent_count < threshold_count:
            return []

        finding = Finding(
            pattern='anonymous_burst',
            severity='high',
            description=f'{recent_count} anonymous requests in 1 minute',
            actor=event.actor
        )
        finding.count = recent_count
        finding.events = window.get_recent_events(seconds=60)
        finding.metadata = {
            'threshold': threshold_count,
            'window': threshold_window
        }
        return [finding]

    def _check_rbac_probe(self, event) -> List[Finding]:
        """Check for RBAC resource probing."""
        rbac_resources = ['roles', 'rolebindings', 'clusterroles', 'clusterrolebindings']
        if event.resource not in rbac_resources:
            return []

        if event.response_code != 403:
            return []

        window = self.actor_windows[event.actor]
        recent_events = window.get_recent_events(seconds=60)

        rbac_probes = [
            e for e in recent_events
            if e.resource in rbac_resources and e.response_code == 403
        ]

        threshold_count, threshold_window = self.config.get_threshold('reconnaissance')

        if len(rbac_probes) < threshold_count:
            return []

        finding = Finding(
            pattern='rbac_probe',
            severity='high',
            description=f'{len(rbac_probes)} RBAC permission probes in 1 minute',
            actor=event.actor
        )
        finding.count = len(rbac_probes)
        finding.events = rbac_probes
        finding.metadata = {
            'threshold': threshold_count,
            'window': threshold_window
        }
        return [finding]

    # Impersonation patterns

    def _check_impersonation_external_ip(self, event) -> List[Finding]:
        """Check for impersonation from external IP."""
        if not event.is_impersonation:
            return []

        if not event.source_ip or event.source_ip == 'unknown':
            return []

        is_external = self.ip_classifier.classify(event.source_ip) == 'external'
        if not is_external:
            return []

        # Check if impersonating privileged identity
        privileged_patterns = ['admin', 'cluster-admin', 'system:masters']
        is_privileged = any(
            pattern in (event.impersonated_user or '').lower() or
            any(pattern in group.lower() for group in event.impersonated_groups)
            for pattern in privileged_patterns
        )

        severity = 'critical' if is_privileged else 'high'
        description = f'Impersonation from external IP {event.source_ip} as {event.impersonated_user}'

        finding = Finding(
            pattern='impersonation_external_ip',
            severity=severity,
            description=description,
            actor=event.actor
        )
        finding.count = 1
        finding.events = [event]
        finding.metadata = {
            'impersonated_user': event.impersonated_user,
            'impersonated_groups': event.impersonated_groups,
            'ip': event.source_ip,
            'resource': event.resource
        }
        return [finding]

    def _check_unusual_impersonation(self, event) -> List[Finding]:
        """Check for unusual impersonation (regular user → admin)."""
        if not event.is_impersonation:
            return []

        # Check if impersonating privileged identity
        privileged_patterns = ['admin', 'cluster-admin', 'system:masters', 'kube:admin']
        is_privileged = any(
            pattern in (event.impersonated_user or '').lower() or
            any(pattern in group.lower() for group in event.impersonated_groups)
            for pattern in privileged_patterns
        )

        if not is_privileged:
            return []

        # Check if actor is non-privileged (doesn't have admin/system in name)
        actor_privileged = any(pattern in event.actor.lower() for pattern in ['admin', 'system:', 'cluster-admin'])

        if actor_privileged:
            return []

        finding = Finding(
            pattern='unusual_impersonation',
            severity='high',
            description=f'{event.actor} impersonating {event.impersonated_user}',
            actor=event.actor
        )
        finding.count = 1
        finding.events = [event]
        finding.metadata = {
            'impersonated_user': event.impersonated_user,
            'impersonated_groups': event.impersonated_groups,
            'resource': event.resource
        }
        return [finding]

    def _check_impersonation_burst(self, event) -> List[Finding]:
        """Check for impersonation burst (5+ identities in 60s)."""
        if not event.is_impersonation:
            return []

        window = self.actor_windows[event.actor]
        recent_events = window.get_recent_events(seconds=60)

        impersonation_events = [e for e in recent_events if e.is_impersonation]

        # Count unique impersonated identities
        unique_identities = set(e.impersonated_user for e in impersonation_events if e.impersonated_user)

        if len(unique_identities) < 5:
            return []

        finding = Finding(
            pattern='impersonation_burst',
            severity='high',
            description=f'{len(unique_identities)} different identities impersonated in 1 minute',
            actor=event.actor
        )
        finding.count = len(unique_identities)
        finding.events = impersonation_events
        finding.metadata = {
            'unique_identities': list(unique_identities)
        }
        return [finding]

    def _check_impersonation_sensitive_action(self, event) -> List[Finding]:
        """Check for impersonation + sensitive action."""
        if not event.is_impersonation:
            return []

        # Check for sensitive actions
        sensitive_actions = [
            ('clusterrolebindings', 'create'),
            ('secrets', 'get'),
            ('secrets', 'list'),
            ('clusterroles', 'create'),
        ]

        is_sensitive = any(
            event.resource == resource and event.verb == verb
            for resource, verb in sensitive_actions
        )

        if not is_sensitive:
            return []

        # Only flag successful actions
        if event.response_code not in [200, 201]:
            return []

        finding = Finding(
            pattern='impersonation_sensitive_action',
            severity='critical',
            description=f'{event.actor} impersonated {event.impersonated_user} to {event.verb} {event.resource}',
            actor=event.actor
        )
        finding.count = 1
        finding.events = [event]
        finding.metadata = {
            'impersonated_user': event.impersonated_user,
            'action': f'{event.verb} {event.resource}',
            'resource_name': event.resource_name or 'unknown'
        }
        return [finding]


def main():
    """CLI entry point for testing."""
    print("StreamingThreatDetector - memory-efficient threat detection")
    print("\nProcesses events one at a time, maintains windowed state for velocity patterns.")
    print("Memory usage: ~20MB vs 8GB for full event caching")


if __name__ == '__main__':
    main()
