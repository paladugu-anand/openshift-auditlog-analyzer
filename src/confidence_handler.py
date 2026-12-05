#!/usr/bin/env python3
"""
Confidence Handler for handling low-confidence queries.

Determines actions based on query confidence scores.
"""

import sys
import os
from typing import Optional, List

# Add src to path for imports
sys.path.insert(0, os.path.dirname(__file__))
from query_parser import ParsedQuery


class Action:
    """Represents an action to take based on query confidence."""

    def __init__(self, action_type: str):
        """
        Initialize action.

        Args:
            action_type: Type of action (execute/confirm/offer_options/ask_rephrase)
        """
        self.action_type = action_type
        self.message: Optional[str] = None
        self.options: Optional[List[str]] = None
        self.parsed_query: Optional[ParsedQuery] = None

    def __repr__(self):
        """String representation for debugging."""
        return f"Action(type={self.action_type}, message={self.message})"


class ConfidenceHandler:
    """Handler for query confidence levels."""

    # Confidence thresholds
    THRESHOLD_EXECUTE = 0.9       # Execute immediately
    THRESHOLD_CONFIRM = 0.7       # Ask for confirmation
    THRESHOLD_OPTIONS = 0.5       # Offer options
    # Below 0.5: Ask to rephrase

    def handle(self, parsed_query: ParsedQuery) -> Action:
        """
        Determine action based on query confidence.

        Args:
            parsed_query: ParsedQuery object with confidence score

        Returns:
            Action object indicating what to do
        """
        confidence = parsed_query.confidence

        if confidence >= self.THRESHOLD_EXECUTE:
            # High confidence - execute immediately
            action = Action('execute')
            action.parsed_query = parsed_query
            return action

        elif confidence >= self.THRESHOLD_CONFIRM:
            # Medium-high confidence - confirm interpretation
            action = Action('confirm')
            action.message = self._generate_confirmation_message(parsed_query)
            action.parsed_query = parsed_query
            return action

        elif confidence >= self.THRESHOLD_OPTIONS:
            # Medium confidence - offer options
            action = Action('offer_options')
            action.message = self._generate_options_message(parsed_query)
            action.options = self._generate_options(parsed_query)
            action.parsed_query = parsed_query
            return action

        else:
            # Low confidence - ask to rephrase
            action = Action('ask_rephrase')
            action.message = self._generate_rephrase_message(parsed_query)
            return action

    def _generate_confirmation_message(self, query: ParsedQuery) -> str:
        """
        Generate confirmation message for medium-high confidence query.

        Args:
            query: ParsedQuery object

        Returns:
            Confirmation message string
        """
        parts = []

        if query.query_type == 'trace':
            if query.actor:
                parts.append(f"show activity for {query.actor}")
            else:
                parts.append("show activity")

        elif query.query_type == 'audit':
            if query.resource:
                parts.append(f"find who accessed {query.resource}")
            else:
                parts.append("find who accessed resources")

        elif query.query_type == 'verify':
            parts.append("verify if")
            if query.actor:
                parts.append(query.actor)
            if query.verb:
                parts.append(query.verb)
            if query.resource:
                parts.append(query.resource)

        elif query.query_type == 'detect':
            parts.append("detect threats")

        elif query.query_type == 'timeline':
            if query.resource:
                parts.append(f"show timeline for {query.resource}")
            else:
                parts.append("show timeline")

        interpretation = " ".join(parts)
        return f"Did you mean: {interpretation}?"

    def _generate_options_message(self, query: ParsedQuery) -> str:
        """
        Generate message for offering options.

        Args:
            query: ParsedQuery object

        Returns:
            Options prompt message
        """
        return "I found multiple possible interpretations:"

    def _generate_options(self, query: ParsedQuery) -> List[str]:
        """
        Generate interpretation options for medium confidence query.

        Args:
            query: ParsedQuery object

        Returns:
            List of interpretation options
        """
        options = []

        # Generate 2-3 plausible interpretations based on what was parsed
        if query.query_type == 'trace':
            if query.actor:
                options.append(f"Show all activity for {query.actor}")
                options.append(f"Trace actions by {query.actor}")
            else:
                options.append("Show all recent activity")
                options.append("Detect suspicious activity")

        elif query.query_type == 'audit':
            if query.resource:
                options.append(f"Find who accessed {query.resource}")
                options.append(f"Show timeline for {query.resource}")
            else:
                options.append("Audit resource access")
                options.append("Show recent activity")

        elif query.query_type == 'verify':
            options.append("Verify if action occurred")
            if query.actor and query.resource:
                options.append(f"Check if {query.actor} accessed {query.resource}")

        elif query.query_type == 'detect':
            options.append("Detect all threats")
            options.append("Find external IP access")
            options.append("Find privilege escalation")

        elif query.query_type == 'timeline':
            if query.resource:
                options.append(f"Show timeline for {query.resource}")
                options.append(f"When was {query.resource} last accessed")

        # Limit to 3 options
        return options[:3]

    def _generate_rephrase_message(self, query: ParsedQuery) -> str:
        """
        Generate message asking user to rephrase query.

        Args:
            query: ParsedQuery object

        Returns:
            Rephrase request message
        """
        examples = [
            "What did user admin do?",
            "Who accessed secret/github-token?",
            "Did anyone access secrets from external IP?",
            "Find privilege escalation attempts",
            "When was namespace/production last accessed?",
        ]

        return (f"I couldn't understand that query. Try asking like:\n"
                f"  - {examples[0]}\n"
                f"  - {examples[1]}\n"
                f"  - {examples[2]}")


def main():
    """CLI entry point for testing."""
    print("ConfidenceHandler - handles low-confidence queries")
    print("\nConfidence thresholds:")
    print("  >= 0.9: Execute immediately")
    print("  0.7-0.89: Ask for confirmation")
    print("  0.5-0.69: Offer options")
    print("  < 0.5: Ask to rephrase")


if __name__ == '__main__':
    main()
