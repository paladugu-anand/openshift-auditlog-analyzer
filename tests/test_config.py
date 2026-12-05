#!/usr/bin/env python3
"""
Unit tests for Config.
"""

import sys
import os
import json
import tempfile

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from config import Config


def test_default_config():
    """Test loading default configuration."""
    config = Config()

    # Check default thresholds exist
    assert 'secret_enumeration' in config.thresholds
    assert 'reconnaissance' in config.thresholds
    assert 'anonymous_burst' in config.thresholds

    # Check default threshold values
    assert config.thresholds['secret_enumeration'] == (10, 300)
    assert config.thresholds['reconnaissance'] == (20, 60)

    # Check default severity levels
    assert 'external_ip_secrets' in config.severity
    assert config.severity['external_ip_secrets'] == 'critical'
    assert config.severity['secret_enumeration'] == 'high'

    print("✓ test_default_config passed")


def test_get_threshold():
    """Test getting threshold for a pattern."""
    config = Config()

    # Existing pattern
    threshold = config.get_threshold('secret_enumeration')
    assert threshold == (10, 300)

    # Non-existing pattern returns default
    threshold = config.get_threshold('nonexistent')
    assert threshold == (10, 60)

    print("✓ test_get_threshold passed")


def test_get_severity():
    """Test getting severity for a pattern."""
    config = Config()

    # Existing pattern
    severity = config.get_severity('external_ip_secrets')
    assert severity == 'critical'

    # Non-existing pattern returns default
    severity = config.get_severity('nonexistent')
    assert severity == 'medium'

    print("✓ test_get_severity passed")


def test_load_from_file():
    """Test loading configuration from file."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        config_data = {
            'thresholds': {
                'secret_enumeration': [15, 300],
                'custom_pattern': [5, 120],
            },
            'severity': {
                'custom_pattern': 'high',
            },
            'max_display_events': 50,
        }
        json.dump(config_data, f)
        config_file = f.name

    try:
        config = Config(config_file)

        # Check overridden threshold
        assert config.thresholds['secret_enumeration'] == (15, 300)

        # Check new custom threshold
        assert config.thresholds['custom_pattern'] == (5, 120)

        # Check new custom severity
        assert config.severity['custom_pattern'] == 'high'

        # Check overridden limit
        assert config.max_display_events == 50

        # Default thresholds should still exist
        assert 'reconnaissance' in config.thresholds

    finally:
        os.unlink(config_file)

    print("✓ test_load_from_file passed")


def test_save_to_file():
    """Test saving configuration to file."""
    config = Config()

    # Modify config
    config.thresholds['custom'] = (25, 180)
    config.severity['custom'] = 'critical'
    config.max_display_events = 75

    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        output_file = f.name

    try:
        config.save_to_file(output_file)

        # Load and verify
        with open(output_file, 'r') as f:
            saved_data = json.load(f)

        assert saved_data['thresholds']['custom'] == [25, 180]
        assert saved_data['severity']['custom'] == 'critical'
        assert saved_data['max_display_events'] == 75

    finally:
        os.unlink(output_file)

    print("✓ test_save_to_file passed")


def test_env_override():
    """Test environment variable overrides."""
    # Set environment variables
    os.environ['AUDIT_THRESHOLD_SECRET_ENUMERATION'] = '25,600'
    os.environ['AUDIT_MAX_DISPLAY_EVENTS'] = '200'

    try:
        config = Config()

        # Check overrides applied
        assert config.thresholds['secret_enumeration'] == (25, 600)
        assert config.max_display_events == 200

    finally:
        # Clean up
        del os.environ['AUDIT_THRESHOLD_SECRET_ENUMERATION']
        del os.environ['AUDIT_MAX_DISPLAY_EVENTS']

    print("✓ test_env_override passed")


def test_invalid_config_file():
    """Test handling of invalid config file."""
    # Non-existent file
    config = Config('/nonexistent/path/config.json')

    # Should fall back to defaults
    assert config.thresholds['secret_enumeration'] == (10, 300)

    print("✓ test_invalid_config_file passed")


def test_malformed_json():
    """Test handling of malformed JSON."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        f.write('{ invalid json }')
        config_file = f.name

    try:
        config = Config(config_file)

        # Should fall back to defaults
        assert config.thresholds['secret_enumeration'] == (10, 300)

    finally:
        os.unlink(config_file)

    print("✓ test_malformed_json passed")


def test_class_method_load():
    """Test Config.load() class method."""
    config = Config.load()

    assert isinstance(config, Config)
    assert config.thresholds['secret_enumeration'] == (10, 300)

    print("✓ test_class_method_load passed")


def test_severity_levels():
    """Test all severity levels are valid."""
    config = Config()

    valid_severities = {'critical', 'high', 'medium', 'low'}

    for pattern, severity in config.severity.items():
        assert severity in valid_severities, f"Invalid severity '{severity}' for pattern '{pattern}'"

    print("✓ test_severity_levels passed")


def test_threshold_format():
    """Test all thresholds have valid format."""
    config = Config()

    for pattern, threshold in config.thresholds.items():
        assert isinstance(threshold, tuple), f"Threshold for '{pattern}' is not a tuple"
        assert len(threshold) == 2, f"Threshold for '{pattern}' doesn't have 2 values"
        count, seconds = threshold
        assert isinstance(count, int) and count > 0, f"Invalid count for '{pattern}'"
        assert isinstance(seconds, int) and seconds > 0, f"Invalid seconds for '{pattern}'"

    print("✓ test_threshold_format passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning Config tests...\n")

    test_default_config()
    test_get_threshold()
    test_get_severity()
    test_load_from_file()
    test_save_to_file()
    test_env_override()
    test_invalid_config_file()
    test_malformed_json()
    test_class_method_load()
    test_severity_levels()
    test_threshold_format()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
