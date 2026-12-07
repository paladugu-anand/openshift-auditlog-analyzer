#!/usr/bin/env python3
"""
Query Parser for natural language audit queries.

Parses queries to determine type, extract entities, and calculate confidence.
"""

import re
import sys
import os
from typing import Optional, Dict, Any, List, Tuple

# Add src to path for imports
sys.path.insert(0, os.path.dirname(__file__))
from entity_extractor import EntityExtractor


class ParsedQuery:
    """Represents a parsed natural language query."""

    def __init__(self):
        """Initialize parsed query."""
        self.query_type: str = 'unknown'           # trace/audit/verify/detect/timeline
        self.actor: Optional[str] = None           # Extracted actor
        self.resource: Optional[str] = None        # Extracted resource (type or type/name)
        self.verb: Optional[str] = None            # Extracted verb
        self.ip_address: Optional[str] = None      # Extracted IP address
        self.modifiers: Dict[str, Any] = {}        # timeframe, source filter, etc.
        self.confidence: float = 0.0               # 0.0 - 1.0
        self.raw_query: str = ''                   # Original query

    def __repr__(self):
        """String representation for debugging."""
        return (f"ParsedQuery(type={self.query_type}, actor={self.actor}, "
                f"resource={self.resource}, confidence={self.confidence:.2f})")


class QueryParser:
    """Parser for natural language audit queries."""

    # Question type patterns
    # Each pattern has keywords and a base confidence boost
    PATTERNS = {
        'trace': {
            'keywords': ['what did', 'what has', 'activity', 'actions', 'show me', 'trace', 'check', 'show', 'from'],
            'indicators': ['do', 'done', 'from'],
            'base_confidence': 0.9,
        },
        'audit': {
            'keywords': ['who', 'accessed', 'deleted', 'created', 'modified', 'which user'],
            'indicators': ['who', 'which'],
            'base_confidence': 0.9,
        },
        'verify': {
            'keywords': ['did', 'has', 'was', 'check if', 'verify', 'confirm'],
            'indicators': ['did anyone', 'did', 'has anyone'],
            'base_confidence': 0.85,
        },
        'detect': {
            'keywords': ['find', 'detect', 'show', 'search for', 'look for'],
            'indicators': ['threat', 'external', 'privilege', 'enumeration', 'reconnaissance', 'impersonation', 'impersonate', 'impersonated'],
            'base_confidence': 0.9,
        },
        'timeline': {
            'keywords': ['when', 'last', 'timeline', 'history'],
            'indicators': ['when was', 'last accessed', 'last modified'],
            'base_confidence': 0.85,
        },
        'coverage': {
            'keywords': ['what time', 'time period', 'log coverage', 'coverage', 'duration'],
            'indicators': ['time period', 'cover', 'duration', 'logs cover'],
            'base_confidence': 0.95,
        },
        'new_actors': {
            'keywords': ['new', 'created after', 'find actors', 'list actors'],
            'indicators': ['new actor', 'new user', 'new serviceaccount', 'created after', 'actors created'],
            'base_confidence': 0.90,
        },
    }

    def __init__(self):
        """Initialize query parser."""
        self.entity_extractor = EntityExtractor()

    def parse(self, query: str) -> ParsedQuery:
        """
        Parse natural language query.

        Args:
            query: Natural language query string

        Returns:
            ParsedQuery object with extracted information
        """
        result = ParsedQuery()
        result.raw_query = query
        query_lower = query.lower()

        # Detect query type
        query_type, type_confidence = self._detect_query_type(query_lower)
        result.query_type = query_type

        # Extract entities
        actors = self.entity_extractor.extract_actors(query)
        resources = self.entity_extractor.extract_resources(query)
        verbs = self.entity_extractor.extract_verbs(query)
        ip_address = self.entity_extractor.extract_ip_address(query)
        timeframe = self.entity_extractor.extract_timeframe(query)
        modifiers = self.entity_extractor.extract_modifiers(query)

        # Populate result
        if actors:
            result.actor = actors[0]  # Use first actor

        if resources:
            # Format as resource or resource/name
            resource_type, resource_name = resources[0]
            if resource_name:
                result.resource = f"{resource_type}/{resource_name}"
            else:
                result.resource = resource_type

        if verbs:
            result.verb = verbs[0]  # Use first verb

        if ip_address:
            result.ip_address = ip_address

        # Store modifiers
        if timeframe:
            start_time, end_time = timeframe
            result.modifiers['start_time'] = start_time
            result.modifiers['end_time'] = end_time

        for modifier, value in modifiers.items():
            result.modifiers[modifier] = value

        # Calculate overall confidence
        result.confidence = self._calculate_confidence(
            query_lower, query_type, type_confidence,
            actors, resources, verbs, ip_address, modifiers
        )

        return result

    def _detect_query_type(self, query_lower: str) -> Tuple[str, float]:
        """
        Detect query type from patterns.

        Args:
            query_lower: Lowercased query string

        Returns:
            Tuple of (query_type, confidence)
        """
        scores = {}

        for query_type, pattern in self.PATTERNS.items():
            score = 0.0

            # Check keywords
            for keyword in pattern['keywords']:
                if keyword in query_lower:
                    score = max(score, pattern['base_confidence'])
                    break

            # Check indicators (boost confidence)
            for indicator in pattern['indicators']:
                if indicator in query_lower:
                    score = min(1.0, score + 0.05)

            if score > 0:
                scores[query_type] = score

        # Strong boost for "when" at start - always timeline query
        if re.match(r'^\s*when\s+', query_lower):
            scores['timeline'] = 0.95

        # Return highest scoring type
        if scores:
            best_type = max(scores.keys(), key=lambda k: scores[k])
            return (best_type, scores[best_type])
        else:
            return ('unknown', 0.0)

    def _calculate_confidence(self, query_lower: str, query_type: str,
                             type_confidence: float, actors: List[str],
                             resources: List[Tuple], verbs: List[str],
                             ip_address: Optional[str],
                             modifiers: Dict) -> float:
        """
        Calculate overall confidence score.

        Args:
            query_lower: Lowercased query
            query_type: Detected query type
            type_confidence: Confidence in query type detection
            actors: Extracted actors
            resources: Extracted resources
            verbs: Extracted verbs
            ip_address: Extracted IP address
            modifiers: Extracted modifiers

        Returns:
            Confidence score (0.0-1.0)
        """
        confidence = type_confidence

        # Boost confidence significantly if IP address is present
        # IP-based queries are very specific
        if ip_address:
            confidence = max(confidence, 0.95)
            return min(1.0, confidence)

        # Adjust based on entity extraction success
        entity_count = 0
        expected_entities = 0

        # For trace queries, expect actor
        if query_type == 'trace':
            expected_entities += 1
            if actors:
                entity_count += 1

        # For audit queries, expect resource
        elif query_type == 'audit':
            expected_entities += 1
            if resources:
                entity_count += 1

        # For verify queries, expect actor or resource
        elif query_type == 'verify':
            expected_entities += 1
            if actors or resources:
                entity_count += 1

        # For detect queries, expect modifiers, resources, or threat keywords
        elif query_type == 'detect':
            expected_entities += 1
            # Threat keywords are implicit entities (e.g., "find privilege escalation")
            threat_keywords = ['threat', 'external', 'privilege', 'escalation', 'enumeration',
                              'reconnaissance', 'impersonation', 'impersonate', 'secret',
                              'anonymous', 'burst', 'forbidden', '403', 'rbac']
            has_threat_keyword = any(keyword in query_lower for keyword in threat_keywords)

            if modifiers or resources or has_threat_keyword:
                entity_count += 1

        # For timeline queries, expect resource
        elif query_type == 'timeline':
            expected_entities += 1
            if resources:
                entity_count += 1

        # Boost confidence if we extracted expected entities
        if expected_entities > 0:
            entity_ratio = entity_count / expected_entities
            confidence = confidence * (0.7 + 0.3 * entity_ratio)

        # Penalize very short queries
        word_count = len(query_lower.split())
        if word_count < 3:
            confidence *= 0.8
        elif word_count < 2:
            confidence *= 0.6

        # Boost if query is well-formed (has question words, complete structure)
        if any(word in query_lower for word in ['what', 'who', 'when', 'did', 'find']):
            confidence = min(1.0, confidence + 0.05)

        # Penalize if query has typos or unclear structure
        # (Simple heuristic: check for common patterns)
        if re.search(r'\b(could have|might have|maybe)\b', query_lower):
            confidence *= 0.9

        return min(1.0, max(0.0, confidence))


def main():
    """CLI entry point for testing."""
    if len(sys.argv) < 2:
        print("Usage: query_parser.py '<query>'")
        print("\nExamples:")
        print("  query_parser.py 'what did user rilis do?'")
        print("  query_parser.py 'who deleted secret/github-token?'")
        print("  query_parser.py 'did anyone access secrets from external IP?'")
        print("  query_parser.py 'find privilege escalation'")
        print("  query_parser.py 'when was secret/db-password last accessed?'")
        sys.exit(1)

    query = sys.argv[1]
    parser = QueryParser()
    result = parser.parse(query)

    print(f"Query: '{query}'\n")
    print(f"Type: {result.query_type}")
    print(f"Confidence: {result.confidence:.2f}")
    print(f"Actor: {result.actor}")
    print(f"Resource: {result.resource}")
    print(f"Verb: {result.verb}")
    print(f"Modifiers: {result.modifiers}")


if __name__ == '__main__':
    main()
