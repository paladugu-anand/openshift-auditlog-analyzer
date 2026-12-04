#!/usr/bin/env python3
"""
Unit tests for EntityExtractor.
"""

import sys
import os
from datetime import datetime, timedelta

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from entity_extractor import EntityExtractor


def test_extract_actors_user():
    """Test extracting user names."""
    queries = [
        "what did user rilis do?",
        "user: admin activity",
        "show me user developer123 events",
    ]

    for query in queries:
        actors = EntityExtractor.extract_actors(query)
        assert len(actors) > 0
        assert any(actor in ['rilis', 'admin', 'developer123'] for actor in actors)

    print("✓ test_extract_actors_user passed")


def test_extract_actors_standalone_name():
    """Test extracting standalone actor names."""
    query = "what did rilis do in the last hour?"
    actors = EntityExtractor.extract_actors(query)

    assert 'rilis' in actors

    print("✓ test_extract_actors_standalone_name passed")


def test_extract_actors_serviceaccount():
    """Test extracting ServiceAccount names."""
    queries = [
        "serviceaccount/argocd-manager activity",
        "sa/pipeline-runner events",
        "system:serviceaccount:openshift-operators:test-operator",
    ]

    actors = []
    for query in queries:
        actors.extend(EntityExtractor.extract_actors(query))

    assert 'argocd-manager' in actors
    assert 'pipeline-runner' in actors
    assert 'test-operator' in actors

    print("✓ test_extract_actors_serviceaccount passed")


def test_extract_resources_type_only():
    """Test extracting resource type without name."""
    query = "who accessed secrets?"
    resources = EntityExtractor.extract_resources(query)

    assert len(resources) > 0
    assert any(r[0] == 'secrets' and r[1] is None for r in resources)

    print("✓ test_extract_resources_type_only passed")


def test_extract_resources_with_name():
    """Test extracting resource with name."""
    query = "who deleted secret/github-token?"
    resources = EntityExtractor.extract_resources(query)

    assert len(resources) > 0
    assert any(r == ('secret', 'github-token') for r in resources)

    print("✓ test_extract_resources_with_name passed")


def test_extract_resources_namespace():
    """Test extracting namespace resource."""
    queries = [
        "namespace production activity",
        "namespace: staging events",
    ]

    for query in queries:
        resources = EntityExtractor.extract_resources(query)
        namespace_resources = [r for r in resources if r[0] == 'namespaces']
        assert len(namespace_resources) > 0

    print("✓ test_extract_resources_namespace passed")


def test_extract_resources_multiple():
    """Test extracting multiple resources."""
    query = "who accessed secrets or configmaps in namespace production?"
    resources = EntityExtractor.extract_resources(query)

    resource_types = [r[0] for r in resources]
    assert 'secrets' in resource_types
    assert 'configmaps' in resource_types
    assert 'namespaces' in resource_types

    print("✓ test_extract_resources_multiple passed")


def test_extract_verbs_get():
    """Test extracting 'get' verb and synonyms."""
    queries = [
        "who accessed the secret?",
        "who read the configmap?",
        "who viewed the pod?",
    ]

    for query in queries:
        verbs = EntityExtractor.extract_verbs(query)
        assert 'get' in verbs

    print("✓ test_extract_verbs_get passed")


def test_extract_verbs_delete():
    """Test extracting 'delete' verb and synonyms."""
    queries = [
        "who deleted the secret?",
        "who removed the pod?",
    ]

    for query in queries:
        verbs = EntityExtractor.extract_verbs(query)
        assert 'delete' in verbs

    print("✓ test_extract_verbs_delete passed")


def test_extract_verbs_create():
    """Test extracting 'create' verb and synonyms."""
    queries = [
        "who created the clusterrolebinding?",
        "who added a new secret?",
    ]

    for query in queries:
        verbs = EntityExtractor.extract_verbs(query)
        assert 'create' in verbs

    print("✓ test_extract_verbs_create passed")


def test_extract_verbs_update():
    """Test extracting 'update' verb and synonyms."""
    queries = [
        "who updated the deployment?",
        "who modified the configmap?",
        "who edited the secret?",
    ]

    for query in queries:
        verbs = EntityExtractor.extract_verbs(query)
        assert 'update' in verbs

    print("✓ test_extract_verbs_update passed")


def test_extract_timeframe_relative_hours():
    """Test extracting relative timeframe in hours."""
    query = "what did admin do in the last 2 hours?"
    result = EntityExtractor.extract_timeframe(query)

    assert result is not None
    start_time, end_time = result

    # Should be approximately 2 hours ago to now
    expected_start = datetime.now() - timedelta(hours=2)
    assert abs((start_time - expected_start).total_seconds()) < 5

    print("✓ test_extract_timeframe_relative_hours passed")


def test_extract_timeframe_relative_minutes():
    """Test extracting relative timeframe in minutes."""
    query = "events in the last 30 minutes"
    result = EntityExtractor.extract_timeframe(query)

    assert result is not None
    start_time, end_time = result

    # Should be approximately 30 minutes ago to now
    expected_start = datetime.now() - timedelta(minutes=30)
    assert abs((start_time - expected_start).total_seconds()) < 5

    print("✓ test_extract_timeframe_relative_minutes passed")


def test_extract_timeframe_relative_days():
    """Test extracting relative timeframe in days."""
    query = "activity in the past 3 days"
    result = EntityExtractor.extract_timeframe(query)

    assert result is not None
    start_time, end_time = result

    # Should be approximately 3 days ago to now
    expected_start = datetime.now() - timedelta(days=3)
    assert abs((start_time - expected_start).total_seconds()) < 5

    print("✓ test_extract_timeframe_relative_days passed")


def test_extract_timeframe_today():
    """Test extracting 'today' timeframe."""
    query = "what happened today?"
    result = EntityExtractor.extract_timeframe(query)

    assert result is not None
    start_time, end_time = result

    # Should start at midnight today
    expected_start = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    assert abs((start_time - expected_start).total_seconds()) < 5

    print("✓ test_extract_timeframe_today passed")


def test_extract_modifiers_external():
    """Test extracting 'external' modifier."""
    queries = [
        "access from external IP",
        "external access to secrets",
        "requests from outside",
    ]

    for query in queries:
        modifiers = EntityExtractor.extract_modifiers(query)
        assert modifiers.get('external') == True

    print("✓ test_extract_modifiers_external passed")


def test_extract_modifiers_failed():
    """Test extracting 'failed' modifier."""
    queries = [
        "failed access attempts",
        "forbidden requests",
        "403 responses",
    ]

    for query in queries:
        modifiers = EntityExtractor.extract_modifiers(query)
        assert modifiers.get('failed') == True

    print("✓ test_extract_modifiers_failed passed")


def test_extract_modifiers_anonymous():
    """Test extracting 'anonymous' modifier."""
    queries = [
        "anonymous access",
        "unauthenticated requests",
    ]

    for query in queries:
        modifiers = EntityExtractor.extract_modifiers(query)
        assert modifiers.get('anonymous') == True

    print("✓ test_extract_modifiers_anonymous passed")


def test_extract_modifiers_multiple():
    """Test extracting multiple modifiers."""
    query = "failed external access attempts"
    modifiers = EntityExtractor.extract_modifiers(query)

    assert modifiers.get('external') == True
    assert modifiers.get('failed') == True

    print("✓ test_extract_modifiers_multiple passed")


def test_complex_query():
    """Test extracting from complex query."""
    query = "what did user admin do with secrets in namespace production in the last 1 hour from external IP?"

    actors = EntityExtractor.extract_actors(query)
    resources = EntityExtractor.extract_resources(query)
    verbs = EntityExtractor.extract_verbs(query)
    timeframe = EntityExtractor.extract_timeframe(query)
    modifiers = EntityExtractor.extract_modifiers(query)

    assert 'admin' in actors
    assert any(r[0] == 'secrets' for r in resources)
    assert any(r == ('namespaces', 'production') for r in resources)
    assert timeframe is not None
    assert modifiers.get('external') == True

    print("✓ test_complex_query passed")


def test_no_entities():
    """Test query with no extractable entities."""
    query = "show me something"

    actors = EntityExtractor.extract_actors(query)
    resources = EntityExtractor.extract_resources(query)
    verbs = EntityExtractor.extract_verbs(query)
    timeframe = EntityExtractor.extract_timeframe(query)

    # May have empty results
    assert isinstance(actors, list)
    assert isinstance(resources, list)
    assert isinstance(verbs, list)

    print("✓ test_no_entities passed")


def run_all_tests():
    """Run all tests."""
    print("\nRunning EntityExtractor tests...\n")

    test_extract_actors_user()
    test_extract_actors_standalone_name()
    test_extract_actors_serviceaccount()
    test_extract_resources_type_only()
    test_extract_resources_with_name()
    test_extract_resources_namespace()
    test_extract_resources_multiple()
    test_extract_verbs_get()
    test_extract_verbs_delete()
    test_extract_verbs_create()
    test_extract_verbs_update()
    test_extract_timeframe_relative_hours()
    test_extract_timeframe_relative_minutes()
    test_extract_timeframe_relative_days()
    test_extract_timeframe_today()
    test_extract_modifiers_external()
    test_extract_modifiers_failed()
    test_extract_modifiers_anonymous()
    test_extract_modifiers_multiple()
    test_complex_query()
    test_no_entities()

    print("\n✅ All tests passed!\n")


if __name__ == '__main__':
    run_all_tests()
