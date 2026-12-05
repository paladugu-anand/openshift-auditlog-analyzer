# Audit Log Analyzer - Query Reference

Complete list of supported natural language queries.

## Core Query Types

### 1. Trace Actor Activity
**Purpose:** See all actions performed by a specific user or ServiceAccount

**Examples:**
```
what did user rilis do?
what did kube:admin do in the last hour?
show me activity for serviceaccount argocd-manager
what did system:serviceaccount:openshift-storage:noobaa do?
trace user admin
```

**Output:** Timeline of all actions (timestamp, verb, resource, source IP, response code)

---

### 2. Audit Resource Access
**Purpose:** See who accessed/modified a specific resource

**Examples:**
```
who deleted secret/github-token?
who accessed production namespace?
who created clusterrolebinding test-privesc?
who modified secret database-password?
show me who accessed secrets
```

**Output:** List of actors who performed actions on the resource

---

### 3. Verify Specific Action
**Purpose:** Check if a specific action occurred

**Examples:**
```
did user admin create clusterrolebindings?
did anyone access secrets from external IP?
has kube:admin deleted any pods?
did system:masters access sensitive data?
```

**Output:** Yes/No with supporting evidence

---

### 4. Timeline Queries
**Purpose:** See when a resource was accessed or modified

**Examples:**
```
when was secret/db-password last accessed?
when was clusterrolebinding test-admin created?
show timeline for pod/myapp
```

**Output:** Chronological timeline with most recent occurrence highlighted

---

## Threat Detection Queries

### 5. Detect All Threats
**Purpose:** Run all threat detection patterns

**Examples:**
```
find all threats
detect threats
show me security issues
```

**Output:** Findings grouped by severity (CRITICAL, HIGH, MEDIUM)

**Detects:**
- External IP access to secrets
- ClusterRoleBinding creation
- Privilege escalation attempts
- Secret enumeration (10+ in 5 min)
- Reconnaissance (20+ 403s in 1 min)
- Anonymous access bursts
- pods/exec from external IPs
- RBAC probing
- Impersonation from external IPs
- Unusual impersonation patterns
- Impersonation bursts
- Impersonation + sensitive actions

---

### 6. External IP Detection
**Purpose:** Find access from external (non-RFC1918) IPs

**Examples:**
```
find external ips
find external IP access
show me external IP threats
detect external access
```

**Flags:**
- CRITICAL: External IP accessing secrets
- CRITICAL: External IP doing pods/exec
- HIGH: External IP general access

---

### 7. Privilege Escalation
**Purpose:** Detect privilege escalation attempts

**Examples:**
```
find privilege escalation
detect privilege escalation
show me RBAC changes
find clusterrolebinding creation
```

**Detects:**
- ClusterRoleBinding creation (CRITICAL)
- 403 bursts on RBAC resources (reconnaissance)
- ServiceAccount token creation from unusual sources

---

### 8. Secret Enumeration
**Purpose:** Detect credential harvesting attempts

**Examples:**
```
detect secret enumeration
find secret access
show me secret enumeration
who is accessing many secrets?
```

**Threshold:** 10+ secret GETs in 5 minutes = HIGH severity

---

### 9. Reconnaissance
**Purpose:** Detect permission probing attacks

**Examples:**
```
find reconnaissance
detect reconnaissance
show me 403 bursts
find permission probing
```

**Threshold:** 20+ 403 responses in 1 minute = HIGH severity

---

### 10. Anonymous Access
**Purpose:** Detect unauthenticated attack attempts

**Examples:**
```
detect anonymous access
find anonymous bursts
show me anonymous requests
```

**Threshold:** 20+ anonymous requests in 1 minute = HIGH severity

---

### 11. Impersonation Detection
**Purpose:** Detect impersonation abuse

**Examples:**
```
find impersonation activity
who impersonated admin?
did user X impersonate anyone?
show impersonation from external IP
detect impersonation
```

**Detects:**
- CRITICAL: Impersonation from external IP
- CRITICAL: Impersonation + sensitive action (create ClusterRoleBinding, access secrets)
- HIGH: Unusual impersonation (regular user → admin)
- HIGH: Impersonation burst (5+ identities in 60 seconds)

---

## Utility Queries

### 12. Log Coverage
**Purpose:** Show time period covered by audit logs

**Examples:**
```
what time period do these logs cover?
show me log coverage
what is the log duration?
when do the logs start and end?
```

**Output:**
- Earliest event timestamp
- Latest event timestamp
- Duration (days, hours, minutes)
- Total event count
- Average event rate per hour

---

### 13. New Actor Detection
**Purpose:** Find ServiceAccounts/users created after a specific date

**Examples:**
```
find new actors created after 2026-11-01
show me new serviceaccounts created after 2026-12-01
list actors created after 2026-10-15
find new users
```

**Output:**
- Actor name (full system:serviceaccount:namespace:name)
- Creation timestamp
- Created by (which actor created it)
- Namespace
- Activity count
- Top verbs and resources
- Response code distribution
- Suspicious pattern flags (403s, secret access, RBAC access)

**Use case:** Production environments are stable - new actors are suspicious

---

## Time Filtering

All query types support time filtering:

**Relative time:**
```
in the last hour
in the last 2 hours
in the last 30 minutes
in the last 7 days
```

**Absolute dates (for new actor detection):**
```
after 2026-12-01
since 2026-11-15
created after 2026-10-01
```

**Examples:**
```
what did kube:admin do in the last hour?
find threats in the last 30 minutes
who accessed secrets in the last 2 hours?
find new actors created after 2026-12-01
```

---

## Modifiers

### Source IP Filtering
```
from external IP
from internal IP
from outside
```

### Response Code Filtering
```
failed
successful
forbidden
unauthorized
403
401
```

**Examples:**
```
did anyone access secrets from external IP?
show me failed login attempts
find 403 errors
```

---

## Supported Usernames

The analyzer handles all Kubernetes/OpenShift username formats:

**Simple usernames:**
- `rilis`
- `admin`
- `developer`

**Colon-separated names:**
- `kube:admin`
- `system:masters`
- `system:authenticated`

**Full ServiceAccount names:**
- `system:serviceaccount:openshift-storage:noobaa`
- `system:serviceaccount:kube-system:expand-controller`

**Query formats:**
```
what did user kube:admin do?
what did kube:admin do?
what did system:masters do?
trace serviceaccount noobaa
```

---

## Resource Name Formats

Both slash and space-separated formats work:

**Slash format:**
```
secret/github-token
clusterrolebinding/test-privesc
pod/myapp
```

**Space format:**
```
secret github-token
clusterrolebinding test-privesc
pod myapp
```

**Resource types only:**
```
secrets
clusterrolebindings
pods
namespaces
```

---

## Confidence Scores

The analyzer assigns confidence scores to understand your query:

- **1.00**: Perfect understanding
- **0.90-0.99**: High confidence
- **0.80-0.89**: Good confidence
- **0.70-0.79**: Medium confidence (may ask for clarification)
- **Below 0.70**: Low confidence (will ask for clarification)

**High-confidence examples:**
- "what did kube:admin do?" → 1.00
- "find privilege escalation" → 1.00
- "detect secret enumeration" → 0.95
- "find external ips" → 1.00
- "who deleted secret/github-token?" → 1.00

---

## Usage

```bash
# Interactive mode
python3 src/analyzer.py /path/to/must-gather

# Single query mode
python3 src/analyzer.py /path/to/must-gather "find all threats"
python3 src/analyzer.py /path/to/must-gather "what did kube:admin do in last hour?"
python3 src/analyzer.py /path/to/must-gather "find new actors created after 2026-11-01"
```

---

## Architecture Notes

**Memory Efficient:**
- Streams events (doesn't load all into memory)
- Processes 4.6M events at ~32MB memory usage
- Suitable for large production audit logs

**Behavioral Analysis:**
- Auto-detects legitimate operator patterns
- Suppresses false positives from reconciliation loops
- No manual whitelisting needed

**Smart Detection:**
- Cross-correlates events (e.g., impersonation + sensitive action)
- Tracks velocity patterns (bursts, enumerations)
- Distinguishes install phases from attacks
