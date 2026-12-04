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
---

# OpenShift Audit Log Analyzer

Analyzes OpenShift/Kubernetes audit logs to answer security and troubleshooting questions.

## Capabilities

### Query Types

**Trace Actor Activity:**
- "what did user X do?"
- "show me serviceaccount/Y activity"
- "what did operator Z do in the last hour?"

**Audit Resource Access:**
- "who deleted secret/token?"
- "who accessed namespace/production?"
- "who created clusterrolebindings?"

**Verify Actions:**
- "did user X delete resource Y?"
- "did anyone access secrets from external IP?"
- "check if X modified Y"

**Detect Threats:**
- "find external IP access"
- "detect privilege escalation"
- "detect secret enumeration"
- "find pods exec operations"

**Timeline Queries:**
- "when was secret/X last accessed?"
- "timeline for resource Y"
- "show activity between T1 and T2"

## Threat Patterns Detected

**Critical:**
- External IP accessing secrets
- ClusterRoleBinding creation
- pods/exec from external IP

**High:**
- Secret enumeration (10+ GETs in 5 min)
- Privilege escalation attempts (403 on RBAC)
- Reconnaissance (403 bursts)
- Anonymous request bursts

**Medium:**
- Off-hours activity
- Unusual user agents
- Velocity anomalies

## Usage

The skill analyzes audit log files from OpenShift/Kubernetes API servers:
- kube-apiserver
- openshift-apiserver
- oauth-apiserver

Supports gzipped (.gz) and plain text files.

## Example

```
You: analyze /path/to/audit.log.gz
You: what did user admin do?

Output:
Timeline for user admin:
14:23:45 | delete | secret/github-token | 10.0.2.3 | kubectl | 200
14:25:12 | create | clusterrolebinding/new-admin | 10.0.2.3 | kubectl | 201
```

## Security

- All analysis is local
- Logs never leave your machine
- No external API calls
- No data storage

## Implementation

Uses Python 3.6+ stdlib only (no external dependencies).
