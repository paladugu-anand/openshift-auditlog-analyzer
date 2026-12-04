# Threat Detection Patterns

## Overview

The analyzer detects security threats using pattern matching and velocity tracking on audit events.

## Critical Severity Patterns

### External IP Accessing Secrets

**What it detects:** Non-RFC1918 IP addresses attempting to read Kubernetes secrets

**Pattern:**
- Resource: `secrets`
- Source IP: Not in RFC1918 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
- Verb: `get`, `list`, `watch`

**Why critical:** Secrets contain credentials - external access suggests:
- Credential theft attempt
- Compromised cluster endpoint
- Misconfigured network policies

**Example:**
```
Actor: system:anonymous
Resource: secret/db-password
Source: 203.0.113.42 (EXTERNAL)
Response: 403 (Forbidden)
```

### ClusterRoleBinding Creation

**What it detects:** New ClusterRoleBindings being created

**Pattern:**
- Resource: `clusterrolebindings`
- Verb: `create`

**Why critical:** ClusterRoleBindings grant cluster-wide permissions:
- Privilege escalation vector
- Persistence mechanism for attackers
- Often binds `cluster-admin` role

**Example:**
```
Actor: user admin
Resource: clusterrolebinding/backdoor-admin
Binding: cluster-admin → user:attacker
```

### pods/exec from External IP

**What it detects:** Container exec attempts from outside the cluster network

**Pattern:**
- Subresource: `pods/exec`
- Source IP: External
- Any response code (even 403 is suspicious)

**Why critical:** pods/exec provides shell access:
- Container escape attempts
- Lateral movement
- Data exfiltration

**Example:**
```
Actor: user unknown
Resource: pod/database-primary
Subresource: exec
Source: 198.51.100.5 (EXTERNAL)
Response: 403 (blocked, but attempted)
```

## High Severity Patterns

### Secret Enumeration

**What it detects:** Rapid secret access attempts (credential harvesting)

**Pattern:**
- Resource: `secrets`
- Verb: `get`, `list`
- Threshold: **10+ requests in 5 minutes** (300 seconds)
- Same actor

**Why high:** Attackers enumerate secrets to find credentials:
- Automated scanning
- Credential harvesting
- Mapping sensitive data

**Example:**
```
Actor: serviceaccount:test:scanner
Count: 15 secret GETs in 4 minutes
Secrets: github-token, db-password, api-key, ssh-key...
```

**Tuning:** Legitimate CI/CD may hit this - check user agent and namespace.

### Privilege Escalation (RBAC Reconnaissance)

**What it detects:** Permission probing via 403 responses on RBAC resources

**Pattern:**
- Resources: `clusterroles`, `clusterrolebindings`, `roles`, `rolebindings`
- Response: `403` (Forbidden)
- Threshold: **20+ in 1 minute** (60 seconds)

**Why high:** Attackers map permissions before escalation:
- Testing what they can access
- Finding misconfigured RBAC
- Pre-escalation reconnaissance

**Example:**
```
Actor: serviceaccount:unknown:probe
Count: 32 × 403 on RBAC resources
Resources: clusterroles (12), namespaces (8), secrets (7)
```

### General Reconnaissance (403 Bursts)

**What it detects:** Broad permission probing across resources

**Pattern:**
- Response: `403` (Forbidden)
- Threshold: **20+ in 1 minute**
- Any resources

**Why high:** Automated scanning for misconfigured permissions:
- Mapping cluster security
- Finding weak points
- Pre-attack reconnaissance

**Example:**
```
Actor: system:anonymous
Count: 45 × 403 in 30 seconds
Top resources: secrets (25), namespaces (10), pods (10)
```

### Anonymous Request Bursts

**What it detects:** High volume of unauthenticated requests

**Pattern:**
- Actor: `system:anonymous`
- Threshold: **20+ requests in 1 minute**
- Exclude: Legitimate OAuth discovery paths

**Why high:** Anonymous bursts suggest:
- Unauthenticated attacks
- Misconfigured clients
- Brute force attempts

**Example:**
```
Actor: system:anonymous
Count: 45 requests in 30 seconds
Source: 203.0.113.42 (EXTERNAL)
Resources: secrets (25), namespaces (10)
All responses: 401 Unauthorized
```

**False positives:** OAuth discovery generates 2-3 anonymous requests (normal).

## Medium Severity Patterns

### Off-Hours Activity

**What it detects:** Access outside expected business hours

**Pattern:**
- Timestamp: Outside 09:00-17:00 (configurable)
- Sensitive resources: secrets, clusterrolebindings
- Successful access (200, 201)

**Why medium:** Legitimate but unusual:
- After-hours deployments (normal)
- Compromised credentials (suspicious if unexpected)

### Unusual User Agents

**What it detects:** Non-standard clients accessing sensitive resources

**Pattern:**
- User-Agent: Not `kubectl`, `oc`, `openshift`, known operators
- Resources: secrets, RBAC resources
- Successful access

**Why medium:** Could indicate:
- Automated tools
- Custom scripts
- Compromised service accounts

**Examples:**
- `curl/7.68.0` accessing secrets
- `python-requests` on RBAC resources
- `wget` listing namespaces

### High-Risk Subresources

**What it detects:** Access to dangerous pod subresources

**Pattern:**
- Subresources: `exec`, `attach`, `portforward`
- Source: Internal IPs (external = CRITICAL)
- Successful access (200)

**Why medium:** Legitimate but risky:
- Debugging tools (normal)
- Container escape vector (if compromised)

## Thresholds Reference

| Pattern | Count | Window | Configurable |
|---------|-------|--------|--------------|
| Secret enumeration | 10 | 300s (5 min) | Yes |
| Reconnaissance | 20 | 60s (1 min) | Yes |
| Anonymous burst | 20 | 60s (1 min) | Yes |
| Velocity spike | 100 | 60s (1 min) | Yes |

## IP Classification

### Internal (RFC1918)
- `10.0.0.0/8`
- `172.16.0.0/12`
- `192.168.0.0/16`
- `127.0.0.0/8` (localhost)
- `169.254.0.0/16` (link-local)
- IPv6: `fc00::/7` (ULA), `fe80::/10` (link-local)

### External
- Any IP not in internal ranges
- Public routable addresses
- Indicates requests from outside cluster network

## Actor Types

### Users
- Format: `user:<username>`
- Example: `user:admin`, `user:rilis`
- Human or external auth

### ServiceAccounts
- Format: `system:serviceaccount:<namespace>:<name>`
- Example: `system:serviceaccount:openshift-operators:insights-operator`
- Operators, controllers, CI/CD

### System Accounts
- `system:anonymous` - Unauthenticated
- `system:kube-controller-manager` - Core controller
- `system:kube-scheduler` - Scheduler

### Operators
- Run as ServiceAccounts (no separate identity)
- Identified by SA name or user agent
- Example: `insights-operator` → `system:serviceaccount:openshift-insights:insights-operator`

## Tuning Recommendations

### Reduce False Positives

**CI/CD secret access:**
- Whitelist known ServiceAccounts
- Filter by namespace (ci-cd namespaces expected)

**Operator activity:**
- Whitelist operator ServiceAccounts
- Filter by user agent (openshift-*, kube-*)

**Scheduled jobs:**
- Whitelist CronJob ServiceAccounts
- Filter by time patterns

### Increase Sensitivity

**Production namespaces:**
- Lower thresholds for critical namespaces
- Flag any external IP access

**High-value secrets:**
- Track specific secret names
- Alert on any access

**Cluster-admin role:**
- Track all ClusterRoleBinding changes
- Alert on new bindings to cluster-admin

## Detection Workflow

```
1. Load audit log
2. Parse events (stream processing)
3. Classify IPs (internal/external)
4. Apply threat patterns
5. Track velocity (time windows)
6. Aggregate findings
7. Rank by severity
8. Report to user
```

## Next Steps

- See [Usage Guide](usage.md) for query examples
- See [Configuration](configuration.md) for threshold tuning (future)
