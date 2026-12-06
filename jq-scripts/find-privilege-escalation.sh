#!/bin/bash
# Find privilege escalation attempts

MUST_GATHER="$1"

echo "=== ClusterRoleBinding Creation ==="
find "$MUST_GATHER" -path "*/audit_logs/*.log*" -type f | \
xargs zgrep -h . 2>/dev/null | \
jq -r '
  select(.objectRef.resource == "clusterrolebindings") |
  select(.verb == "create") |
  select(.responseStatus.code == 200 or .responseStatus.code == 201) |
  [
    .requestReceivedTimestamp,
    .user.username,
    (.objectRef.name // "unknown"),
    .responseStatus.code,
    .sourceIPs[0]
  ] | 
  @tsv
' | column -t -s $'\t'

echo ""
echo "=== RBAC Permission Probes (403 bursts) ==="
find "$MUST_GATHER" -path "*/audit_logs/*.log*" -type f | \
xargs zgrep -h . 2>/dev/null | \
jq -r '
  select(.responseStatus.code == 403) |
  select(.objectRef.resource == "clusterroles" or 
         .objectRef.resource == "clusterrolebindings" or
         .objectRef.resource == "roles" or
         .objectRef.resource == "rolebindings") |
  [
    .requestReceivedTimestamp,
    .user.username,
    .verb,
    .objectRef.resource,
    .sourceIPs[0]
  ] | 
  @tsv
' | column -t -s $'\t'
