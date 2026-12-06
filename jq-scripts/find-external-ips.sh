#!/bin/bash
# Find external IPs accessing any resources

MUST_GATHER="$1"

find "$MUST_GATHER" -path "*/audit_logs/*.log*" -type f | \
xargs zgrep -h . 2>/dev/null | \
jq -r '
  select(.sourceIPs and (.sourceIPs | length > 0)) |
  # Exclude RFC1918, loopback, and link-local
  select(.sourceIPs[0] | test("^(?!10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.|127\\.|::1|169\\.254\\.)") ) |
  [
    .requestReceivedTimestamp,
    .user.username,
    .verb,
    (.objectRef.resource + "/" + (.objectRef.name // "unknown")),
    .sourceIPs[0],
    .responseStatus.code,
    (.objectRef.namespace // "")
  ] | 
  @tsv
' | column -t -s $'\t'
