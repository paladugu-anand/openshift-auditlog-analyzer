---
name: openshift-auditlog-analyzer
description: Analyze OpenShift/Kubernetes audit logs for security investigations and troubleshooting
triggers:
  - audit
  - audit log
  - security investigation
  - who accessed
  - who deleted
  - what did
  - detect threat
  - find privilege
  - impersonation
  - new actors
  - log coverage
---

# OpenShift Audit Log Analyzer

Analyzes OpenShift/Kubernetes audit logs to answer security and troubleshooting questions using natural language queries.

## Quick Start Commands

**Find all threats:**
```
find all threats
```

**Check specific user activity:**
```
what did kube:admin do in the last hour?
```

**Verify log coverage:**
```
what time period do these logs cover?
```

**Find new suspicious accounts:**
```
find new actors created after 2026-12-01
```

## Core Query Types

**1. Trace Actor Activity**
- `what did kube:admin do?`
- `trace serviceaccount argocd-manager`
- `show activity for system:masters`

**2. Audit Resource Access**
- `who deleted secret/github-token?`
- `who accessed production namespace?`
- `who created clusterrolebinding test-admin?`

**3. Verify Specific Actions**
- `did user admin create clusterrolebindings?`
- `did anyone access secrets from external IP?`
- `has kube:admin deleted any pods?`

**4. Timeline Queries**
- `when was secret/db-password last accessed?`
- `show timeline for clusterrolebinding test-privesc`

## Threat Detection Commands

**All Threats:**
```
find all threats
detect threats
```

**Specific Threat Patterns:**
- `find external ips` - Detect access from outside the cluster
- `find privilege escalation` - ClusterRoleBinding creation, RBAC probing
- `detect secret enumeration` - Credential harvesting (10+ in 5 min)
- `find reconnaissance` - Permission probing (20+ 403s in 1 min)
- `detect anonymous access` - Unauthenticated bursts
- `find impersonation activity` - Impersonation abuse detection

## Utility Commands

**Log Coverage:**
```
what time period do these logs cover?
show me log coverage
```
Shows: time range, duration, event count, rate per hour

**New Actor Detection:**
```
find new actors created after 2026-12-01
show me new serviceaccounts created after 2026-11-15
```
Shows: creation time, creator, activity, suspicious patterns

## Threat Patterns Detected

**CRITICAL:**
- External IP accessing secrets
- ClusterRoleBinding creation
- pods/exec from external IP
- Impersonation from external IP
- Impersonation + sensitive actions (secrets, RBAC)

**HIGH:**
- Secret enumeration (10+ GETs in 5 min)
- Privilege escalation attempts (403 bursts on RBAC)
- Reconnaissance (20+ 403s in 1 min)
- Anonymous request bursts (20+ in 1 min)
- Unusual impersonation (regular user → admin)
- Impersonation bursts (5+ identities in 60s)
- RBAC probing patterns

**Behavioral Analysis:**
- Auto-detects legitimate operator patterns
- Suppresses false positives from reconciliation loops
- No manual whitelisting needed

## Advanced Features

**Username Formats** - Handles all Kubernetes/OpenShift formats:
- Simple: `rilis`, `admin`
- Colon-separated: `kube:admin`, `system:masters`
- Full ServiceAccounts: `system:serviceaccount:openshift-storage:noobaa`

**Time Filtering:**
- Relative: `in the last hour`, `in the last 30 minutes`
- Absolute: `after 2026-12-01`, `since 2026-11-15`

**Resource Formats:**
- Slash: `secret/github-token`, `clusterrolebinding/test-privesc`
- Space: `secret github-token`, `clusterrolebinding test-privesc`

**Query Confidence:**
- Most queries score 0.95-1.00 confidence
- Shows understanding of your natural language

## Usage

```bash
# Analyze must-gather or audit log directory
python3 src/analyzer.py /path/to/must-gather

# Single query mode
python3 src/analyzer.py /path/to/must-gather "find all threats"
python3 src/analyzer.py /path/to/must-gather "what did kube:admin do?"
```

**Supported log sources:**
- kube-apiserver
- openshift-apiserver
- oauth-apiserver
- OpenShift must-gather archives

Supports gzipped (.gz) and plain text files.

## Example Session

```
You: what time period do these logs cover?
Output: Earliest: 2026-11-30 14:39:28 UTC
        Latest: 2026-12-05 13:46:26 UTC
        Duration: 4 days, 23 hours
        Events: 4,624,077 (38,820/hour)

You: find all threats
Output: 🔴 CRITICAL: 2 findings
        - External IP 203.0.113.42 accessing secrets (5 events)
        - ClusterRoleBinding created by kube:admin

        🟠 HIGH: 3 findings
        - Secret enumeration: system:serviceaccount:test:scanner (15 in 4 min)
        ...

You: what did kube:admin do in the last hour?
Output: Timeline for kube:admin (2523 events):
        13:45:23 | get    | users              | 10.0.1.5 | oc | 200
        13:46:12 | create | clusterrolebinding | 10.0.1.5 | oc | 201
        ...
```

## Performance

**Memory Efficient:**
- Streams events (doesn't load all into memory)
- Processes 4.6M events at ~32MB RAM
- Suitable for large production audit logs (500MB+)

## Security

- All analysis is local
- Logs never leave your machine
- No external API calls
- No data storage
- Uses Python 3.6+ stdlib only (no external dependencies)

## Documentation

Full query reference: `QUERY-REFERENCE.md`
