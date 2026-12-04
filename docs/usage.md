# Usage Guide

## Quick Start

```bash
claude chat
You: analyze audit log /path/to/kube-apiserver-audit.log.gz
You: what did user admin do?
```

## Query Types

### 1. Trace Actor Activity

**Find all actions by a specific user or ServiceAccount:**

```
You: what did user rilis do?
You: show me serviceaccount/argocd-manager activity
You: what did operator insights-operator do in the last hour?
```

**Output:**
```
Timeline for user rilis:
13:45:23 | get    | pods/myapp        | 10.0.1.5 | kubectl/1.31 | 200
13:46:12 | delete | secret/old-token  | 10.0.1.5 | kubectl/1.31 | 200
13:47:33 | create | pod/test-app      | 10.0.1.5 | kubectl/1.31 | 201

Summary: 23 operations across 3 namespaces
```

### 2. Audit Resource Access

**Find who accessed a specific resource:**

```
You: who deleted secret/github-token?
You: who accessed namespace/production?
You: who created clusterrolebindings?
```

**Output:**
```
Actors who deleted secret/github-token:

user admin
  14:23:45 | 10.0.2.3 | kubectl/1.31 | 200
  
serviceaccount:ci-cd:pipeline-runner
  14:25:12 | 10.128.0.5 | python-requests | 403 (Forbidden)

Summary: 2 actors, 1 successful deletion
```

### 3. Verify Specific Actions

**Check if something happened:**

```
You: did user admin delete secret/token?
You: did anyone access secrets from external IP?
You: check if serviceaccount/test accessed production namespace
```

**Output:**
```
✅ YES - External IP access to secrets detected

Finding:
14:35:12 | user unknown | get | secret/db-password
           Source: 203.0.113.42 (EXTERNAL)
           User Agent: curl/7.68.0
           Response: 403 (Forbidden)

Recommendation: Investigate source IP 203.0.113.42
```

### 4. Detect Threats

**Find security issues:**

```
You: detect external IP access
You: find privilege escalation attempts
You: detect secret enumeration
You: find pods exec operations
```

**Output:**
```
🔴 CRITICAL FINDINGS: 2

1. External IP accessing secrets
   Actor: user unknown
   Resource: secret/db-password
   Source: 203.0.113.42 (EXTERNAL)
   Time: 14:35:12
   Response: 403 (Forbidden)

2. External IP pods/exec
   Actor: system:anonymous
   Resource: pod/admin-debug
   Source: 198.51.100.5 (EXTERNAL)
   Time: 15:22:33
   Response: 403 (Forbidden)
```

### 5. Timeline Queries

**Find when something happened:**

```
You: when was secret/db-password last accessed?
You: timeline for namespace/production
You: show activity between 14:00 and 15:00
```

**Output:**
```
Last access: 2026-12-04 14:35:12

Recent timeline:
14:35:12 | user admin      | get | 10.0.2.3 | 200
14:12:45 | sa:app:backend  | get | 10.128.5.3 | 200
13:50:23 | user developer  | get | 10.0.1.8 | 200

Summary: Accessed 15 times in last 24 hours
```

## Threat Patterns

### Critical Severity

- **External IP accessing secrets** - Non-RFC1918 IP attempting to read secrets
- **ClusterRoleBinding creation** - Potential privilege escalation
- **pods/exec from external IP** - Container access from outside network

### High Severity

- **Secret enumeration** - 10+ secret GETs in 5 minutes
- **Privilege escalation** - 403s on RBAC resources (reconnaissance)
- **Reconnaissance** - 20+ 403 responses in 1 minute
- **Anonymous bursts** - 20+ anonymous requests in 1 minute

### Medium Severity

- **Off-hours activity** - Access outside business hours
- **Unusual user agents** - Unexpected clients
- **Velocity anomalies** - Unusual request rates

## Supported Audit Log Sources

### OpenShift/Kubernetes API Servers

- `kube-apiserver-audit.log`
- `openshift-apiserver-audit.log`
- `oauth-apiserver-audit.log`

### File Formats

- Plain text: `.log`
- Gzipped: `.log.gz`

### Must-gather Locations

```
audit_logs/kube-apiserver/*/audit.log*
audit_logs/openshift-apiserver/*/audit.log*
audit_logs/oauth-apiserver/*/audit.log*
```

## Advanced Usage

### Time Filtering

```
You: what did user rilis do in the last hour?
You: show activity between 2026-12-04 14:00 and 15:00
You: timeline for today
```

### Namespace Filtering

```
You: what did user admin do in namespace production?
You: who accessed production namespace?
```

### Combining Filters

```
You: did anyone from external IP access secrets in production?
You: find failed access attempts in the last hour
You: show 403 responses from external IPs
```

## Tips

1. **Be specific**: "user admin" vs "admin" (could be namespace or other resource)
2. **Use resource/name format**: "secret/github-token" is clearer than "github-token"
3. **Start broad, narrow down**: "what did X do?" then filter by time/namespace
4. **Check threat patterns regularly**: "detect threats" for automatic scanning

## Security Notice

⚠️ **Audit logs contain sensitive information:**
- User identities
- Resource names (may reveal architecture)
- IP addresses
- Timestamps

This skill runs **locally only** - logs never leave your machine.

## Next Steps

- See [Threat Patterns](threat-patterns.md) for detection details
- See [Examples](../examples/) for sample queries
