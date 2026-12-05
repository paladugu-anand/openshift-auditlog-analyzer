#!/usr/bin/env python3
"""
Unit tests for ConfidenceHandler.
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from confidence_handler import ConfidenceHandler, Action
from query_parser import ParsedQuery


def test_high_confidence_execute():
    """Test high confidence query executes immediately."""
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'
    query.confidence = 0.95

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert action.action_type == 'execute'
    assert action.parsed_query == query

    print("✓ test_high_confidence_execute passed")


def test_medium_high_confidence_confirm():
    """Test medium-high confidence query asks for confirmation."""
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'
    query.confidence = 0.75

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert action.action_type == 'confirm'
    assert action.message is not None
    assert 'Did you mean' in action.message

    print("✓ test_medium_high_confidence_confirm passed")


def test_medium_confidence_options():
    """Test medium confidence query offers options."""
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'
    query.confidence = 0.6

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert action.action_type == 'offer_options'
    assert action.message is not None
    assert action.options is not None
    assert len(action.options) > 0
    assert len(action.options) <= 3

    print("✓ test_medium_confidence_options passed")


def test_low_confidence_rephrase():
    """Test low confidence query asks to rephrase."""
    query = ParsedQuery()
    query.query_type = 'unknown'
    query.confidence = 0.3

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert action.action_type == 'ask_rephrase'
    assert action.message is not None
    assert 'couldn\'t understand' in action.message.lower()

    print("✓ test_low_confidence_rephrase passed")


def test_confidence_threshold_boundaries():
    """Test exact threshold boundaries."""
    handler = ConfidenceHandler()

    # Exactly 0.9 - should execute
    query = ParsedQuery()
    query.confidence = 0.9
    action = handler.handle(query)
    assert action.action_type == 'execute'

    # Just below 0.9 - should confirm
    query.confidence = 0.89
    action = handler.handle(query)
    assert action.action_type == 'confirm'

    # Exactly 0.7 - should confirm
    query.confidence = 0.7
    action = handler.handle(query)
    assert action.action_type == 'confirm'

    # Just below 0.7 - should offer options
    query.confidence = 0.69
    action = handler.handle(query)
    assert action.action_type == 'offer_options'

    # Exactly 0.5 - should offer options
    query.confidence = 0.5
    action = handler.handle(query)
    assert action.action_type == 'offer_options'

    # Below 0.5 - should ask rephrase
    query.confidence = 0.49
    action = handler.handle(query)
    assert action.action_type == 'ask_rephrase'

    print("✓ test_confidence_threshold_boundaries passed")


def test_confirmation_message_trace():
    """Test confirmation message for trace query."""
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'
    query.confidence = 0.75

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert 'admin' in action.message

    print("✓ test_confirmation_message_trace passed")


def test_confirmation_message_audit():
    """Test confirmation message for audit query."""
    query = ParsedQuery()
    query.query_type = 'audit'
    query.resource = 'secrets'
    query.confidence = 0.75

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert 'secrets' in action.message

    print("✓ test_confirmation_message_audit passed")


def test_options_generation_trace():
    """Test options generation for trace query."""
    query = ParsedQuery()
    query.query_type = 'trace'
    query.actor = 'admin'
    query.confidence = 0.6

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert len(action.options) >= 1
    assert len(action.options) <= 3
    # Should mention the actor
    assert any('admin' in opt for opt in action.options)

    print("✓ test_options_generation_trace passed")


def test_options_generation_detect():
    """Test options generation for detect query."""
    query = ParsedQuery()
    query.query_type = 'detect'
    query.confidence = 0.6

    handler = ConfidenceHandler()
    action = handler.handle(query)

    assert len(action.options) >= 1
    # Should offer threat-related options
    assert any('threat' in opt.lower() or 'privilege' in opt.lower() or 'external' in opt.lower()
               for opt in action.options)

    print("✓ test_options_generation_detect passed")


def test_rephrase_message_has_examples():
    """Test rephrase message includes examples."""
    query = ParsedQuery()
    query.confidence = 0.3

    handler = ConfidenceHandler()
    action = handler.handle(query)

    # Should include examples
    assert 'What did' in action.message or 'Who' in action.message or 'Did' in action.message

    print("✓ test_rephrase_message_has_examples passed")


def test_action_repr():
    """Test Action string representation."""
    action = Action('execute')
    action.message = "Test message"

    repr_str = repr(action)
    assert 'execute' in repr_str

    print("✓ test_action_repr passed")


def test_all_query_types_confirmation():
    """Test confirmation messages for all query types."""
    handler = ConfidenceHandler()

    query_types = ['trace', 'audit', 'verify', 'detect', 'timeline']

    for qtype in query_types:
        query = ParsedQuery()
        query.query_type = qtype
        query.confidence = 0.75
        query.actor = 'test-actor'
        query.resource = 'test-resource'

        action = handler.handle(query)
        assert action.action_type == 'confirm'
        assert action.message is not None

    print("✓ test_all_query_types_confirmation passed")


def test_all_query_types_options():
    """Test option generation for all query types."""
    handler = ConfidenceHandler()

    query_types = ['trace', 'audit', 'verify', 'detect', 'timeline']

    for qtype in query_types:
        query = ParsedQuery()
        query.query_type = qtype
        query.confidence = 0.6
        query.actor = 'test-actor'
        query.resource = 'test-resource'

        action = handler.handle(query)
        assert action.action_type == 'offer_options'
        assert action.options is not None
        assert len(action.options) >= 1

    print("✓ test_all_query_types_options passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning ConfidenceHandler tests...\n")

    test_high_confidence_execute()
    test_medium_high_confidence_confirm()
    test_medium_confidence_options()
    test_low_confidence_rephrase()
    test_confidence_threshold_boundaries()
    test_confirmation_message_trace()
    test_confirmation_message_audit()
    test_options_generation_trace()
    test_options_generation_detect()
    test_rephrase_message_has_examples()
    test_action_repr()
    test_all_query_types_confirmation()
    test_all_query_types_options()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
