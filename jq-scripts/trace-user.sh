#!/bin/bash
# Trace specific user activity

MUST_GATHER="$1"
USERNAME="$2"

if [ -z "$USERNAME" ]; then
  echo "Usage: $0 <must-gather-path> <username>"
  exit 1
fi

find "$MUST_GATHER" -path "*/audit_logs/*.log*" -type f | \
xargs zgrep -h . 2>/dev/null | \
jq -r --arg user "$USERNAME" '
  select(.user.username == $user) |
  [
    .requestReceivedTimestamp,
    .verb,
    (.objectRef.resource + "/" + (.objectRef.name // "unknown")),
    .responseStatus.code,
    .sourceIPs[0],
    (.objectRef.namespace // "")
  ] | 
  @tsv
' | column -t -s $'\t'
