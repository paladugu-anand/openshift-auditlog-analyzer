# Test Fixtures

Sample audit events for testing the analyzer.

## sample-audit-events.json

Contains 8 audit events covering different scenarios:

### Event 1: Legitimate Secret Access (OK)
- **Actor:** `admin`
- **Action:** GET secret/db-password
- **Source:** 10.0.2.3 (internal)
- **Result:** 200 OK
- **Pattern:** Legitimate admin access

### Event 2: External IP Secret Access (CRITICAL)
- **Actor:** `system:anonymous`
- **Action:** GET secret/api-key
- **Source:** 203.0.113.42 (EXTERNAL)
- **Result:** 403 Forbidden
- **Pattern:** **External IP accessing secrets** (CRITICAL threat)

### Event 3: ClusterRoleBinding Creation (CRITICAL)
- **Actor:** `admin`
- **Action:** CREATE clusterrolebinding/new-admin-binding
- **Source:** 10.0.2.5 (internal)
- **Result:** 201 Created
- **Pattern:** **ClusterRoleBinding creation** (CRITICAL - privilege escalation)

### Event 4: pods/exec from External IP (CRITICAL)
- **Actor:** `system:anonymous`
- **Action:** CREATE pods/database-primary/exec
- **Source:** 198.51.100.5 (EXTERNAL)
- **Result:** 403 Forbidden
- **Pattern:** **pods/exec from external IP** (CRITICAL threat)

### Event 5: CI/CD Secret List (OK)
- **Actor:** `serviceaccount:ci-cd:pipeline-runner`
- **Action:** LIST secrets in ci-cd namespace
- **Source:** 10.128.3.5 (internal)
- **Result:** 200 OK
- **Pattern:** Legitimate CI/CD activity

### Event 6: RBAC Reconnaissance (HIGH)
- **Actor:** `serviceaccount:test:scanner`
- **Action:** LIST clusterroles
- **Source:** 10.128.5.99 (internal)
- **Result:** 403 Forbidden
- **Pattern:** **Privilege escalation attempt** (HIGH - probing RBAC)

### Event 7: Legitimate pods/exec (MEDIUM)
- **Actor:** `developer`
- **Action:** CREATE pods/debug-tools/exec
- **Source:** 10.0.1.8 (internal)
- **Result:** 200 OK
- **Pattern:** Legitimate debugging (MEDIUM - high-risk subresource)

### Event 8: Operator Activity (OK)
- **Actor:** `serviceaccount:openshift-insights:insights-operator`
- **Action:** LIST namespaces
- **Source:** 10.128.0.15 (internal)
- **Result:** 200 OK
- **Pattern:** Normal operator activity

## Expected Threat Detections

When analyzing this file, the tool should detect:

**Critical (3):**
1. External IP accessing secrets (Event 2)
2. ClusterRoleBinding creation (Event 3)
3. pods/exec from external IP (Event 4)

**High (1):**
4. RBAC reconnaissance (Event 6) - 403 on clusterroles

**Medium (1):**
5. High-risk subresource access (Event 7) - pods/exec from internal

**Clean (3):**
- Events 1, 5, 8 - Legitimate operations

## IP Classification

**Internal IPs (RFC1918):**
- 10.0.2.3
- 10.0.2.5
- 10.0.1.8
- 10.128.3.5 (pod network)
- 10.128.5.99 (pod network)
- 10.128.0.15 (pod network)

**External IPs:**
- 203.0.113.42 (TEST-NET-3, used for examples)
- 198.51.100.5 (TEST-NET-2, used for examples)

## Actor Types

**Users:**
- admin
- developer

**ServiceAccounts:**
- system:serviceaccount:ci-cd:pipeline-runner
- system:serviceaccount:test:scanner
- system:serviceaccount:openshift-insights:insights-operator

**System:**
- system:anonymous

## Usage

### Parse All Events
```bash
python src/parser.py tests/fixtures/sample-audit-events.json
```

### Detect Threats
```bash
python src/threat_detector.py tests/fixtures/sample-audit-events.json
```

### Filter by Actor
```bash
python src/filter.py --actor admin tests/fixtures/sample-audit-events.json
```

### Filter by External Source
```bash
python src/filter.py --source external tests/fixtures/sample-audit-events.json
```

## Creating More Fixtures

To add test cases:
1. Copy real audit events (scrub sensitive data)
2. Use `jq` to format: `jq -c . < input.log > output.json`
3. Update this README with scenario description
4. Document expected detections

## Scrubbing Real Audit Logs

Before using real logs as fixtures:

```bash
# Remove sensitive fields
jq 'del(.user.extra, .requestObject, .responseObject, .requestPayload)' \
  < real-audit.log > scrubbed.json

# Anonymize IPs (keep internal/external classification)
# Replace real IPs with RFC5737 test IPs
sed -i 's/8\.8\.8\.8/203.0.113.42/g' scrubbed.json
```
