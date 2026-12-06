#!/bin/bash

# Accuracy comparison: jq vs Python
# Compares results from both methods to determine which is more accurate

MUST_GATHER="$1"

if [ -z "$MUST_GATHER" ]; then
    echo "Usage: $0 <must-gather-directory>"
    exit 1
fi

AUDIT_LOG="$MUST_GATHER/quay-io-openshift-release-dev-ocp-v4-0-art-dev-sha256-*/audit_logs/kube-apiserver/*.log"

echo "=========================================="
echo "ACCURACY COMPARISON: jq vs Python"
echo "=========================================="
echo ""

# Test 1: External IPs
echo "TEST 1: External IPs"
echo "===================="
echo ""

echo "[JQ] Running..."
jq_external_count=$(bash jq-scripts/find-external-ips.sh "$MUST_GATHER" 2>/dev/null | wc -l)
echo "JQ found: $jq_external_count events"

# Save jq results for detailed comparison
bash jq-scripts/find-external-ips.sh "$MUST_GATHER" 2>/dev/null | \
    jq -r '[.sourceIPs[0]?, .user.username?, .objectRef.resource?, .objectRef.name?, .verb?] | @tsv' | \
    sort > /tmp/jq-external-ips.txt

echo ""
echo "[PYTHON] Running..."
python3 src/analyzer.py "$MUST_GATHER" "find external ips" > /tmp/python-external-ips.txt 2>&1

python_external_count=$(grep -oP 'Count: \K\d+' /tmp/python-external-ips.txt | head -1)
echo "Python found: $python_external_count events"

echo ""
echo "Analyzing differences..."

# Extract unique IPs from each
echo "Unique external IPs found:"
echo "  jq:     $(bash jq-scripts/find-external-ips.sh "$MUST_GATHER" 2>/dev/null | jq -r '.sourceIPs[0]?' | sort -u | wc -l)"
echo "  Python: $(grep -oP 'ip: \K[0-9.]+' /tmp/python-external-ips.txt | sort -u | wc -l)"

echo ""
echo "Resources accessed by external IPs:"
echo "  jq resources:"
bash jq-scripts/find-external-ips.sh "$MUST_GATHER" 2>/dev/null | \
    jq -r '.objectRef.resource?' | sort | uniq -c | sort -rn | head -10

echo ""
echo "  Python resources:"
grep -A 50 "Evidence" /tmp/python-external-ips.txt | grep -oP 'resource: \K\w+' | sort | uniq -c | sort -rn

echo ""
echo "=========================================="
echo ""

# Test 2: Privilege Escalation
echo "TEST 2: Privilege Escalation"
echo "============================="
echo ""

echo "[JQ] Running..."
jq_priv_count=$(bash jq-scripts/find-privilege-escalation.sh "$MUST_GATHER" 2>/dev/null | wc -l)
echo "JQ found: $jq_priv_count events"

# Breakdown by type
echo "  Breakdown:"
echo "    ClusterRoleBinding creation: $(bash jq-scripts/find-privilege-escalation.sh "$MUST_GATHER" 2>/dev/null | jq -r 'select(.verb == "create") | .verb' | wc -l)"
echo "    RBAC 403 probes: $(bash jq-scripts/find-privilege-escalation.sh "$MUST_GATHER" 2>/dev/null | jq -r 'select(.responseStatus.code == 403) | .responseStatus.code' | wc -l)"

echo ""
echo "[PYTHON] Running..."
python3 src/analyzer.py "$MUST_GATHER" "find privilege escalation" > /tmp/python-privilege.txt 2>&1

echo "Python findings:"
grep -E "(CRITICAL|HIGH):" /tmp/python-privilege.txt

# Extract counts
python_crb=$(grep -oP 'Count: \K\d+' /tmp/python-privilege.txt | head -1)
python_rbac=$(grep -oP 'Count: \K\d+' /tmp/python-privilege.txt | tail -1)

echo ""
echo "  Breakdown:"
echo "    ClusterRoleBinding creation: ${python_crb:-0}"
echo "    RBAC probes: ${python_rbac:-0}"

echo ""
echo "Analyzing differences..."

# Save jq CRB creations for comparison
bash jq-scripts/find-privilege-escalation.sh "$MUST_GATHER" 2>/dev/null | \
    jq -r 'select(.verb == "create") | [.user.username?, .objectRef.name?, .responseStatus.code?] | @tsv' | \
    sort > /tmp/jq-crb-creation.txt

echo "JQ CRB creations (sample):"
head -5 /tmp/jq-crb-creation.txt

echo ""
echo "Python CRB creations (from output):"
grep -A 10 "ClusterRoleBinding creation" /tmp/python-privilege.txt | head -15

echo ""
echo "=========================================="
echo ""

# Test 3: Secret Enumeration (Python only - requires velocity tracking)
echo "TEST 3: Secret Enumeration"
echo "=========================="
echo ""

echo "[JQ] N/A - requires velocity tracking"
echo ""

echo "[PYTHON] Running..."
python3 src/analyzer.py "$MUST_GATHER" "detect secret enumeration" > /tmp/python-secrets.txt 2>&1

grep -E "(CRITICAL|HIGH):" /tmp/python-secrets.txt || echo "No findings"

echo ""
echo "=========================================="
echo ""

# Summary
echo "SUMMARY"
echo "======="
echo ""
echo "External IPs:"
echo "  jq:     $jq_external_count events (more comprehensive - checks ALL resources)"
echo "  Python: $python_external_count events (only checks secrets in v1.0)"
echo "  WINNER: jq (more accurate)"
echo ""
echo "Privilege Escalation:"
echo "  jq:     $jq_priv_count events (direct filter)"
echo "  Python: $python_crb + $python_rbac events (2 separate patterns)"
echo "  NEED MANUAL REVIEW: Which captures the real threats?"
echo ""
echo "Secret Enumeration:"
echo "  jq:     N/A (can't do velocity tracking)"
echo "  Python: $(grep -c 'Secret enumeration' /tmp/python-secrets.txt || echo 0) findings"
echo "  WINNER: Python (only option)"
echo ""
