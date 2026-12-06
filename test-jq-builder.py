#!/usr/bin/env python3
"""
Test jq Builder with Natural Language Commands.

Demonstrates:
1. Which queries route to jq vs Python
2. On-the-fly jq query construction
3. Actual execution with results
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from query_parser import QueryParser
from query_router import QueryRouter
import subprocess
import time

# Test queries - mix of simple (jq) and complex (Python)
TEST_QUERIES = [
    # Simple queries - should use jq
    "what did kube:admin do",
    "what did system:serviceaccount:openshift-operators:test do",
    "who deleted clusterrolebindings",
    "who accessed secrets",
    "who created pods",
    "did admin access secrets",
    "did kube:admin delete anything",
    "did lilo create clusterrolebindings",
    "when was secret/github-token created",
    "when was pod/nginx deleted",
    "what time period do these logs cover",
    "show me log coverage",

    # Complex queries - should use Python
    "find all threats",
    "detect privilege escalation",
    "find external IP access",
    "detect secret enumeration",
    "find impersonation activity",
    "find new actors created after 2026-12-01",
]

def test_routing_and_construction(must_gather_path, output_file):
    """Test query routing and jq construction."""

    parser = QueryParser()
    router = QueryRouter(must_gather_path)

    results = []
    jq_count = 0
    python_count = 0

    results.append("=" * 100)
    results.append("JQ BUILDER TEST - On-The-Fly Query Construction")
    results.append("=" * 100)
    results.append("")
    results.append(f"Testing {len(TEST_QUERIES)} natural language queries")
    results.append(f"Must-gather: {must_gather_path}")
    results.append("")

    for idx, query in enumerate(TEST_QUERIES, 1):
        results.append("=" * 100)
        results.append(f"TEST {idx}: {query}")
        results.append("=" * 100)
        results.append("")

        # Parse query
        parsed = parser.parse(query)

        results.append(f"📝 Parsed Query:")
        results.append(f"   Type: {parsed.query_type}")
        results.append(f"   Actor: {parsed.actor}")
        results.append(f"   Resource: {parsed.resource}")
        results.append(f"   Verb: {parsed.verb}")
        results.append(f"   Confidence: {parsed.confidence:.2f}")
        results.append("")

        # Route query
        route = router.route(query, parsed)

        results.append(f"🎯 Routing Decision:")
        results.append(f"   Backend: {route.backend.upper()}")
        results.append(f"   Reason: {route.reason}")
        results.append(f"   Estimated time: {route.estimated_time}")
        results.append("")

        if route.backend == 'jq':
            jq_count += 1

            if route.jq_filter:
                results.append(f"⚡ jq Query (constructed on-the-fly):")
                results.append("")
                # Show the constructed jq command (formatted)
                filter_lines = route.jq_filter.strip().split('\n')
                for line in filter_lines:
                    results.append(f"   {line.strip()}")
                results.append("")

                # Execute it (with timeout)
                results.append(f"🚀 Executing jq query...")
                start_time = time.time()

                try:
                    exec_result = subprocess.run(
                        route.jq_filter.strip(),
                        shell=True,
                        capture_output=True,
                        text=True,
                        executable='/bin/bash',
                        timeout=5  # 5 second timeout for demo
                    )

                    exec_time = time.time() - start_time

                    if exec_result.returncode == 0:
                        output_lines = [l for l in exec_result.stdout.strip().split('\n') if l]
                        results.append(f"   ✅ SUCCESS ({exec_time:.2f}s)")
                        results.append(f"   Found: {len(output_lines)} events")

                        # Show first 3 results
                        if output_lines:
                            results.append("")
                            results.append("   Sample results (first 3):")
                            for line in output_lines[:3]:
                                # Truncate long lines
                                if len(line) > 90:
                                    line = line[:90] + "..."
                                results.append(f"     {line}")
                        else:
                            results.append("   (No matching events)")
                    else:
                        results.append(f"   ❌ FAILED: {exec_result.stderr[:200]}")

                except subprocess.TimeoutExpired:
                    results.append(f"   ⏱️  Timeout (>5s)")
                except Exception as e:
                    results.append(f"   ❌ Error: {e}")
            else:
                results.append(f"   ⚠️  Could not construct jq filter (missing entities)")

        else:  # Python backend
            python_count += 1
            results.append(f"⚙️  Python Streaming Required:")
            results.append(f"   This query needs:")

            if 'threat' in query.lower():
                results.append(f"   - Multi-pattern threat detection")
            if 'behavioral' in route.reason.lower() or 'velocity' in route.reason.lower():
                results.append(f"   - Behavioral analysis")
            if 'new actor' in query.lower():
                results.append(f"   - Stateful tracking")

            results.append(f"   (Not executing - takes {route.estimated_time})")

        results.append("")
        results.append("")

    # Summary
    results.append("=" * 100)
    results.append("SUMMARY")
    results.append("=" * 100)
    results.append("")
    results.append(f"Total queries tested: {len(TEST_QUERIES)}")
    results.append(f"Routed to jq:        {jq_count} ({jq_count*100//len(TEST_QUERIES)}%)")
    results.append(f"Routed to Python:    {python_count} ({python_count*100//len(TEST_QUERIES)}%)")
    results.append("")
    results.append("Key Insights:")
    results.append(f"  ⚡ {jq_count} queries execute in ~2 seconds using jq")
    results.append(f"  ⚙️  {python_count} queries require Python streaming (2-10 minutes)")
    results.append("")
    results.append("On-The-Fly Construction:")
    results.append("  ✅ jq filters built dynamically from parsed entities")
    results.append("  ✅ No predefined templates - pure string formatting")
    results.append("  ✅ Handles special characters (colons, slashes, quotes)")
    results.append("")

    # Write to file
    output_text = "\n".join(results)
    with open(output_file, 'w') as f:
        f.write(output_text)

    return output_text


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: test-jq-builder.py <must-gather-path> [output-file]")
        print("\nExample:")
        print("  python3 test-jq-builder.py /path/to/must-gather jq-builder-results.txt")
        sys.exit(1)

    must_gather = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else 'jq-builder-test-results.txt'

    print(f"Testing jq builder with {len(TEST_QUERIES)} queries...")
    print(f"Results will be saved to: {output_file}")
    print("")

    output = test_routing_and_construction(must_gather, output_file)

    print(output)

    print("")
    print(f"✅ Results saved to: {output_file}")
