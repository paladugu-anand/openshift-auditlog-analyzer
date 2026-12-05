#!/usr/bin/env python3
"""
Configuration for audit log analyzer.

Defines thresholds, severity levels, and other settings.
"""

import os
import json
from typing import Optional, Dict, Tuple


class Config:
    """Configuration for audit log analyzer."""

    # Velocity thresholds: (count, seconds)
    # These define when velocity-based patterns trigger
    DEFAULT_THRESHOLDS = {
        'secret_enumeration': (10, 300),      # 10 requests in 5 minutes
        'reconnaissance': (20, 60),            # 20 requests in 1 minute
        'anonymous_burst': (20, 60),           # 20 requests in 1 minute
        'velocity_spike': (100, 60),           # 100 requests in 1 minute
        'rbac_probe': (20, 60),                # 20 RBAC 403s in 1 minute
        'impersonation_burst': (5, 60),        # 5 identities in 1 minute
    }

    # Severity assignments for threat patterns
    DEFAULT_SEVERITY = {
        # Critical threats
        'external_ip_secrets': 'critical',
        'clusterrolebinding_creation': 'critical',
        'pods_exec_external': 'critical',
        'pods_attach_external': 'critical',
        'impersonation_external_ip': 'critical',
        'impersonation_sensitive_action': 'critical',

        # High severity threats
        'secret_enumeration': 'high',
        'reconnaissance': 'high',
        'rbac_probe': 'high',
        'anonymous_burst': 'high',
        'privilege_escalation': 'high',
        'unusual_impersonation': 'high',
        'impersonation_burst': 'high',

        # Medium severity
        'off_hours_access': 'medium',
        'unusual_user_agent': 'medium',
        'pods_exec_internal': 'medium',
        'pods_attach_internal': 'medium',

        # Low severity
        'velocity_spike': 'low',
    }

    # Maximum events to display by default
    DEFAULT_MAX_DISPLAY_EVENTS = 100

    # Maximum events to process per query (safety limit)
    DEFAULT_MAX_EVENTS_LIMIT = 1000000

    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize configuration.

        Args:
            config_file: Optional path to JSON config file
        """
        # Start with defaults
        self.thresholds = self.DEFAULT_THRESHOLDS.copy()
        self.severity = self.DEFAULT_SEVERITY.copy()
        self.max_display_events = self.DEFAULT_MAX_DISPLAY_EVENTS
        self.max_events_limit = self.DEFAULT_MAX_EVENTS_LIMIT

        # Load from file if provided
        if config_file:
            self._load_from_file(config_file)

        # Apply environment variable overrides
        self._apply_env_overrides()

    def _load_from_file(self, config_file: str) -> None:
        """
        Load configuration from JSON file.

        Args:
            config_file: Path to JSON config file
        """
        try:
            with open(config_file, 'r') as f:
                config_data = json.load(f)

            # Update thresholds
            if 'thresholds' in config_data:
                for key, value in config_data['thresholds'].items():
                    if isinstance(value, list) and len(value) == 2:
                        self.thresholds[key] = tuple(value)

            # Update severity
            if 'severity' in config_data:
                self.severity.update(config_data['severity'])

            # Update limits
            if 'max_display_events' in config_data:
                self.max_display_events = config_data['max_display_events']

            if 'max_events_limit' in config_data:
                self.max_events_limit = config_data['max_events_limit']

        except (FileNotFoundError, json.JSONDecodeError, KeyError) as e:
            print(f"Warning: Could not load config file {config_file}: {e}")
            print("Using default configuration.")

    def _apply_env_overrides(self) -> None:
        """Apply environment variable overrides."""
        # Override specific thresholds
        # Format: AUDIT_THRESHOLD_SECRET_ENUMERATION=15,300
        for key in self.thresholds.keys():
            env_key = f'AUDIT_THRESHOLD_{key.upper()}'
            env_value = os.environ.get(env_key)
            if env_value:
                try:
                    count, seconds = env_value.split(',')
                    self.thresholds[key] = (int(count), int(seconds))
                except ValueError:
                    print(f"Warning: Invalid threshold format for {env_key}: {env_value}")

        # Override max display events
        max_display = os.environ.get('AUDIT_MAX_DISPLAY_EVENTS')
        if max_display:
            try:
                self.max_display_events = int(max_display)
            except ValueError:
                print(f"Warning: Invalid AUDIT_MAX_DISPLAY_EVENTS: {max_display}")

    def get_threshold(self, pattern: str) -> Tuple[int, int]:
        """
        Get threshold for a pattern.

        Args:
            pattern: Pattern name

        Returns:
            Tuple of (count, seconds)
        """
        return self.thresholds.get(pattern, (10, 60))

    def get_severity(self, pattern: str) -> str:
        """
        Get severity for a pattern.

        Args:
            pattern: Pattern name

        Returns:
            Severity level (critical, high, medium, low)
        """
        return self.severity.get(pattern, 'medium')

    def save_to_file(self, config_file: str) -> None:
        """
        Save current configuration to JSON file.

        Args:
            config_file: Path to output file
        """
        config_data = {
            'thresholds': {k: list(v) for k, v in self.thresholds.items()},
            'severity': self.severity,
            'max_display_events': self.max_display_events,
            'max_events_limit': self.max_events_limit,
        }

        with open(config_file, 'w') as f:
            json.dump(config_data, f, indent=2)

    @classmethod
    def load(cls, config_file: Optional[str] = None) -> 'Config':
        """
        Class method to load configuration.

        Args:
            config_file: Optional path to JSON config file

        Returns:
            Config instance
        """
        return cls(config_file)


def main():
    """CLI entry point for testing."""
    import sys

    if len(sys.argv) > 1:
        config_file = sys.argv[1]
        config = Config.load(config_file)
        print(f"Loaded config from: {config_file}")
    else:
        config = Config()
        print("Using default configuration")

    print("\nThresholds:")
    for pattern, (count, seconds) in config.thresholds.items():
        print(f"  {pattern}: {count} requests in {seconds}s")

    print("\nSeverity levels:")
    for pattern, severity in sorted(config.severity.items()):
        print(f"  {pattern}: {severity}")

    print(f"\nMax display events: {config.max_display_events}")
    print(f"Max events limit: {config.max_events_limit}")


if __name__ == '__main__':
    main()
