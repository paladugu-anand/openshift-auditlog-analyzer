#!/usr/bin/env python3
"""
Entity Extractor for parsing natural language queries.

Extracts actors, resources, verbs, timeframes, and modifiers from queries.
"""

import re
from typing import List, Tuple, Optional, Dict
from datetime import datetime, timedelta


class EntityExtractor:
    """Extract entities from natural language audit queries."""

    # Verb patterns (action words)
    VERB_PATTERNS = {
        'get': ['get', 'read', 'access', 'accessed', 'view', 'viewed'],
        'list': ['list', 'listed', 'enumerate', 'enumerated'],
        'create': ['create', 'created', 'add', 'added'],
        'update': ['update', 'updated', 'modify', 'modified', 'edit', 'edited', 'patch', 'patched'],
        'delete': ['delete', 'deleted', 'remove', 'removed'],
        'watch': ['watch', 'watched'],
    }

    # Time patterns
    TIME_PATTERNS = [
        (r'last\s+(\d+)\s+(second|minute|hour|day)s?', 'relative'),
        (r'past\s+(\d+)\s+(second|minute|hour|day)s?', 'relative'),
        (r'in the last\s+(\d+)\s+(second|minute|hour|day)s?', 'relative'),
        (r'today', 'today'),
        (r'yesterday', 'yesterday'),
    ]

    # Modifier patterns
    MODIFIER_PATTERNS = {
        'external': [r'external\s+ip', r'external', r'from\s+outside'],
        'internal': [r'internal\s+ip', r'internal', r'from\s+inside'],
        'failed': [r'failed', r'forbidden', r'unauthorized', r'403', r'401'],
        'successful': [r'successful', r'succeeded', r'200', r'201'],
        'anonymous': [r'anonymous', r'unauthenticated'],
    }

    # Common Kubernetes/OpenShift resources
    KNOWN_RESOURCES = [
        'pods', 'services', 'deployments', 'configmaps', 'secrets',
        'namespaces', 'nodes', 'persistentvolumeclaims', 'persistentvolumes',
        'serviceaccounts', 'roles', 'rolebindings', 'clusterroles', 'clusterrolebindings',
        'routes', 'builds', 'imagestreams', 'deploymentconfigs',
    ]

    @staticmethod
    def extract_actors(query: str) -> List[str]:
        """
        Extract actor names from query.

        Args:
            query: Natural language query

        Returns:
            List of actor names found
        """
        actors = []
        query_lower = query.lower()

        # Pattern: "user <name>"
        user_pattern = r'user[:\s]+([a-z0-9._-]+)'
        for match in re.finditer(user_pattern, query_lower):
            actors.append(match.group(1))

        # Pattern: "serviceaccount/<name>" or "sa/<name>"
        sa_pattern = r'(?:serviceaccount|sa)[:/]([a-z0-9._-]+)'
        for match in re.finditer(sa_pattern, query_lower):
            actors.append(match.group(1))

        # Pattern: "system:serviceaccount:namespace:name"
        system_sa_pattern = r'system:serviceaccount:[a-z0-9-]+:([a-z0-9._-]+)'
        for match in re.finditer(system_sa_pattern, query_lower):
            actors.append(match.group(1))

        # Pattern: standalone username after "did" or "has"
        # e.g., "what did rilis do"
        name_pattern = r'(?:did|has)\s+([a-z][a-z0-9._-]*)\s+(?:do|access|delete|create)'
        for match in re.finditer(name_pattern, query_lower):
            potential_actor = match.group(1)
            # Skip common verbs that might match
            if potential_actor not in ['they', 'it', 'this', 'that', 'anyone', 'someone']:
                actors.append(potential_actor)

        return actors

    @staticmethod
    def extract_resources(query: str) -> List[Tuple[str, Optional[str]]]:
        """
        Extract resources from query.

        Args:
            query: Natural language query

        Returns:
            List of (resource_type, resource_name) tuples
        """
        resources = []
        query_lower = query.lower()

        # Pattern: "resource/name" format
        resource_name_pattern = r'([a-z]+)/([a-z0-9._-]+)'
        for match in re.finditer(resource_name_pattern, query_lower):
            resource_type = match.group(1)
            resource_name = match.group(2)
            resources.append((resource_type, resource_name))

        # Pattern: known resource types as standalone
        for resource_type in EntityExtractor.KNOWN_RESOURCES:
            # Match whole word
            if re.search(r'\b' + resource_type + r'\b', query_lower):
                # Check if already captured with name
                already_captured = any(r[0] == resource_type for r in resources)
                if not already_captured:
                    resources.append((resource_type, None))

        # Pattern: "namespace <name>"
        namespace_pattern = r'namespace[:\s]+([a-z0-9-]+)'
        for match in re.finditer(namespace_pattern, query_lower):
            namespace_name = match.group(1)
            resources.append(('namespaces', namespace_name))

        return resources

    @staticmethod
    def extract_verbs(query: str) -> List[str]:
        """
        Extract action verbs from query.

        Args:
            query: Natural language query

        Returns:
            List of normalized verbs (get, list, create, update, delete, watch)
        """
        verbs = []
        query_lower = query.lower()

        # Check each verb pattern
        for normalized_verb, variants in EntityExtractor.VERB_PATTERNS.items():
            for variant in variants:
                if re.search(r'\b' + variant + r'\b', query_lower):
                    if normalized_verb not in verbs:
                        verbs.append(normalized_verb)
                    break

        return verbs

    @staticmethod
    def extract_timeframe(query: str) -> Optional[Tuple[datetime, datetime]]:
        """
        Extract timeframe from query.

        Args:
            query: Natural language query

        Returns:
            Tuple of (start_time, end_time) or None if no timeframe found
        """
        query_lower = query.lower()
        now = datetime.now()

        # Check each time pattern
        for pattern, pattern_type in EntityExtractor.TIME_PATTERNS:
            match = re.search(pattern, query_lower)
            if not match:
                continue

            if pattern_type == 'relative':
                # Extract amount and unit
                amount = int(match.group(1))
                unit = match.group(2)

                # Calculate timedelta
                if unit.startswith('second'):
                    delta = timedelta(seconds=amount)
                elif unit.startswith('minute'):
                    delta = timedelta(minutes=amount)
                elif unit.startswith('hour'):
                    delta = timedelta(hours=amount)
                elif unit.startswith('day'):
                    delta = timedelta(days=amount)
                else:
                    continue

                start_time = now - delta
                end_time = now
                return (start_time, end_time)

            elif pattern_type == 'today':
                start_time = now.replace(hour=0, minute=0, second=0, microsecond=0)
                end_time = now
                return (start_time, end_time)

            elif pattern_type == 'yesterday':
                start_time = (now - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
                end_time = now.replace(hour=0, minute=0, second=0, microsecond=0)
                return (start_time, end_time)

        return None

    @staticmethod
    def extract_modifiers(query: str) -> Dict[str, bool]:
        """
        Extract query modifiers.

        Args:
            query: Natural language query

        Returns:
            Dictionary of modifiers found (e.g., {'external': True, 'failed': True})
        """
        modifiers = {}
        query_lower = query.lower()

        # Check each modifier pattern
        for modifier_name, patterns in EntityExtractor.MODIFIER_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, query_lower):
                    modifiers[modifier_name] = True
                    break

        return modifiers


def main():
    """CLI entry point for testing."""
    import sys

    if len(sys.argv) < 2:
        print("Usage: entity_extractor.py '<query>'")
        print("\nExamples:")
        print("  entity_extractor.py 'what did user rilis do in the last hour?'")
        print("  entity_extractor.py 'who deleted secret/github-token?'")
        print("  entity_extractor.py 'did anyone access secrets from external IP?'")
        sys.exit(1)

    query = sys.argv[1]

    print(f"Query: {query}\n")
    print(f"Actors: {EntityExtractor.extract_actors(query)}")
    print(f"Resources: {EntityExtractor.extract_resources(query)}")
    print(f"Verbs: {EntityExtractor.extract_verbs(query)}")
    print(f"Timeframe: {EntityExtractor.extract_timeframe(query)}")
    print(f"Modifiers: {EntityExtractor.extract_modifiers(query)}")


if __name__ == '__main__':
    main()
