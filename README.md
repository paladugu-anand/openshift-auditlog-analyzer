# OpenShift Audit Log Analyzer - Claude Skill

Analyze OpenShift/Kubernetes audit logs for security investigations, troubleshooting, and compliance.

## Features

- **Natural Language Queries** - Ask questions like "what did user X do?" or "who deleted secret Y?"
- **Threat Detection** - Automatically detect external IP access, privilege escalation, secret enumeration
- **Timeline Analysis** - Track when resources were accessed or modified
- **Actor Tracing** - See all actions by users, ServiceAccounts, or operators
- **Resource Auditing** - Find who accessed specific resources

## Quick Start

```bash
# Installation
git clone https://github.com/[org]/openshift-auditlog-analyzer.git
ln -s $(pwd)/openshift-auditlog-analyzer ~/.claude/skills/openshift-auditlog-analyzer

# Verify
claude skills list  # Should show: openshift-auditlog-analyzer

# Use with Claude
claude chat
You: analyze audit log /path/to/audit.log.gz
You: what did user admin do?
You: detect external IP access
```

## Example Queries

```
- "what did user rilis do in the last hour?"
- "who deleted secret/github-token?"
- "did anyone access secrets from external IP?"
- "find privilege escalation attempts"
- "when was production namespace last accessed?"
```

## Requirements

- Claude Code CLI or Desktop
- Python 3.6+
- Access to OpenShift/Kubernetes audit logs

## Documentation

- [Installation Guide](docs/installation.md)
- [Usage Examples](docs/usage.md)
- [Threat Patterns](docs/threat-patterns.md)

## Security Notice

⚠️ Audit logs may contain sensitive information. This skill runs locally - logs never leave your machine.

## License

MIT License - see LICENSE file
