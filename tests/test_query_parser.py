#!/usr/bin/env python3
"""
Unit tests for QueryParser.
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from query_parser import QueryParser, ParsedQuery


def test_parse_trace_query():
    """Test parsing trace query."""
    queries = [
        "what did user rilis do?",
        "what has admin done?",
        "show me user developer activity",
    ]

    parser = QueryParser()

    for query in queries:
        result = parser.parse(query)
        assert result.query_type == 'trace'
        assert result.confidence >= 0.6

    print("✓ test_parse_trace_query passed")


def test_parse_audit_query():
    """Test parsing audit query."""
    queries = [
        "who deleted secret/github-token?",
        "who accessed namespace production?",
        "which user created clusterrolebindings?",
    ]

    parser = QueryParser()

    for query in queries:
        result = parser.parse(query)
        assert result.query_type == 'audit'
        assert result.confidence >= 0.6

    print("✓ test_parse_audit_query passed")


def test_parse_verify_query():
    """Test parsing verify query."""
    queries = [
        "did user admin delete the secret?",
        "did anyone access secrets from external IP?",
        "has user rilis done anything suspicious?",
    ]

    parser = QueryParser()

    for query in queries:
        result = parser.parse(query)
        assert result.query_type == 'verify'
        assert result.confidence >= 0.6

    print("✓ test_parse_verify_query passed")


def test_parse_detect_query():
    """Test parsing detect query."""
    queries = [
        "find privilege escalation",
        "detect external IP access",
        "find secret enumeration",
    ]

    parser = QueryParser()

    for query in queries:
        result = parser.parse(query)
        assert result.query_type == 'detect'
        assert result.confidence >= 0.6

    print("✓ test_parse_detect_query passed")


def test_parse_timeline_query():
    """Test parsing timeline query."""
    queries = [
        "when was secret/db-password last accessed?",
        "timeline for namespace production",
    ]

    parser = QueryParser()

    for query in queries:
        result = parser.parse(query)
        assert result.query_type == 'timeline'
        assert result.confidence >= 0.6

    print("✓ test_parse_timeline_query passed")


def test_extract_actor():
    """Test actor extraction."""
    query = "what did user rilis do?"
    parser = QueryParser()
    result = parser.parse(query)

    assert result.actor == 'rilis'
    assert result.query_type == 'trace'

    print("✓ test_extract_actor passed")


def test_extract_resource():
    """Test resource extraction."""
    query = "who deleted secret/github-token?"
    parser = QueryParser()
    result = parser.parse(query)

    assert result.resource == 'secret/github-token'
    assert result.query_type == 'audit'

    print("✓ test_extract_resource passed")


def test_extract_verb():
    """Test verb extraction."""
    query = "who deleted the secret?"
    parser = QueryParser()
    result = parser.parse(query)

    assert result.verb == 'delete'
    assert result.query_type == 'audit'

    print("✓ test_extract_verb passed")


def test_extract_timeframe():
    """Test timeframe extraction."""
    query = "what did admin do in the last 2 hours?"
    parser = QueryParser()
    result = parser.parse(query)

    assert 'start_time' in result.modifiers
    assert 'end_time' in result.modifiers

    print("✓ test_extract_timeframe passed")


def test_extract_modifiers():
    """Test modifier extraction."""
    query = "did anyone access secrets from external IP?"
    parser = QueryParser()
    result = parser.parse(query)

    assert result.modifiers.get('external') == True

    print("✓ test_extract_modifiers passed")


def test_confidence_high():
    """Test high confidence query."""
    query = "what did user admin do in the last hour?"
    parser = QueryParser()
    result = parser.parse(query)

    # Should have high confidence (clear query type, actor extracted)
    assert result.confidence >= 0.9

    print("✓ test_confidence_high passed")


def test_confidence_medium():
    """Test medium confidence query."""
    query = "what has rilis did"  # Grammatically awkward but parseable
    parser = QueryParser()
    result = parser.parse(query)

    # Should have lower confidence due to awkward phrasing
    assert result.confidence < 0.9
    assert result.confidence >= 0.5

    print("✓ test_confidence_medium passed")


def test_confidence_low():
    """Test low confidence query."""
    query = "rilis something"  # Very vague
    parser = QueryParser()
    result = parser.parse(query)

    # Should have low confidence
    assert result.confidence < 0.7

    print("✓ test_confidence_low passed")


def test_short_query_penalty():
    """Test confidence penalty for very short queries."""
    query = "who what"
    parser = QueryParser()
    result = parser.parse(query)

    # Short query should reduce confidence
    assert result.confidence < 0.8

    print("✓ test_short_query_penalty passed")


def test_complex_query():
    """Test parsing complex query with multiple entities."""
    query = "what did user admin do with secrets in namespace production in the last 1 hour from external IP?"
    parser = QueryParser()
    result = parser.parse(query)

    assert result.query_type == 'trace'
    assert result.actor == 'admin'
    assert result.resource == 'secrets'
    assert 'start_time' in result.modifiers
    assert result.modifiers.get('external') == True
    assert result.confidence >= 0.8

    print("✓ test_complex_query passed")


def test_ambiguous_query():
    """Test query that could match multiple types."""
    query = "find what admin did"  # Could be trace, detect, or verify
    parser = QueryParser()
    result = parser.parse(query)

    # Should pick one type
    assert result.query_type in ['trace', 'detect', 'verify']
    # Confidence might be lower due to ambiguity
    assert result.confidence > 0.0

    print("✓ test_ambiguous_query passed")


def test_resource_type_only():
    """Test query with resource type but no name."""
    query = "who accessed secrets?"
    parser = QueryParser()
    result = parser.parse(query)

    assert result.resource == 'secrets'
    assert '/' not in result.resource

    print("✓ test_resource_type_only passed")


def test_resource_with_name():
    """Test query with resource type and name."""
    query = "who accessed secret/db-password?"
    parser = QueryParser()
    result = parser.parse(query)

    assert result.resource == 'secret/db-password'
    assert '/' in result.resource

    print("✓ test_resource_with_name passed")


def test_no_entities():
    """Test query with no extractable entities."""
    query = "show me something"
    parser = QueryParser()
    result = parser.parse(query)

    # Should still detect a type (probably detect or trace)
    assert result.query_type != 'unknown'
    # But confidence should be lower without entities
    assert result.confidence < 0.9

    print("✓ test_no_entities passed")


def test_parsed_query_repr():
    """Test ParsedQuery string representation."""
    result = ParsedQuery()
    result.query_type = 'trace'
    result.actor = 'admin'
    result.confidence = 0.95

    repr_str = repr(result)
    assert 'trace' in repr_str
    assert 'admin' in repr_str
    assert '0.95' in repr_str

    print("✓ test_parsed_query_repr passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning QueryParser tests...\n")

    test_parse_trace_query()
    test_parse_audit_query()
    test_parse_verify_query()
    test_parse_detect_query()
    test_parse_timeline_query()
    test_extract_actor()
    test_extract_resource()
    test_extract_verb()
    test_extract_timeframe()
    test_extract_modifiers()
    test_confidence_high()
    test_confidence_medium()
    test_confidence_low()
    test_short_query_penalty()
    test_complex_query()
    test_ambiguous_query()
    test_resource_type_only()
    test_resource_with_name()
    test_no_entities()
    test_parsed_query_repr()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
