# OpenShift Audit Log Analyzer

**Version 1.0** | Natural language audit log analysis for OpenShift/Kubernetes

Analyze OpenShift/Kubernetes audit logs for security investigations using natural language queries.

## Features

- **Natural Language Queries** - Ask questions like "what did user X do?" or "who deleted secret Y?"
- **Threat Detection** - Detect external IP access, privilege escalation, secret enumeration, reconnaissance
- **Timeline Analysis** - Track when resources were accessed or modified
- **Actor Tracing** - See all actions by users, ServiceAccounts, or operators
- **Resource Auditing** - Find who accessed specific resources

## Quick Start

### Installation

```bash
git clone https://github.com/paladugu-anand/openshift-auditlog-analyzer.git
cd openshift-auditlog-analyzer
```

### Standalone Usage

```bash
python3 src/analyzer.py /path/to/must-gather "who deleted clusterrolebindings?"
```

### As Claude Skill

```bash
# Link as Claude skill
ln -s $(pwd) ~/.claude/skills/openshift-auditlog-analyzer

# Use with Claude
claude chat
You: analyze audit logs in /path/to/must-gather
You: what did user admin do?
You: detect threats
```

## Example Queries

**Trace Actor Activity:**
```bash
python3 src/analyzer.py ~/must-gather "what did user rilis do?"
python3 src/analyzer.py ~/must-gather "show me serviceaccount/argocd-manager activity"
```

**Audit Resource Access:**
```bash
python3 src/analyzer.py ~/must-gather "who deleted secret/github-token?"
python3 src/analyzer.py ~/must-gather "who accessed namespace/production?"
```

**Verify Actions:**
```bash
python3 src/analyzer.py ~/must-gather "did anyone access secrets from external IP?"
python3 src/analyzer.py ~/must-gather "did admin delete clusterrolebindings?"
```

**Detect Threats:**
```bash
python3 src/analyzer.py ~/must-gather "detect threats"
python3 src/analyzer.py ~/must-gather "find external IP access"
python3 src/analyzer.py ~/must-gather "find privilege escalation"
```

**Timeline Queries:**
```bash
python3 src/analyzer.py ~/must-gather "when was secret/pull-secret last accessed?"
python3 src/analyzer.py ~/must-gather "timeline for namespace/openshift-monitoring"
```

## Architecture

**Components:**
- `audit_log_parser.py` - Streams events from must-gather audit logs
- `query_parser.py` - Parses natural language queries (NLP)
- `query_executor.py` - Executes queries against events
- `threat_pattern_matcher.py` - Detects 8 threat patterns
- `output_formatter.py` - Formats results as tables/findings
- `analyzer.py` - Main CLI integrating all components

**Threat Patterns Detected:**
- External IP accessing secrets (CRITICAL)
- ClusterRoleBinding creation (CRITICAL)
- pods/exec from external IP (CRITICAL)
- Secret enumeration (HIGH)
- Reconnaissance / 403 bursts (HIGH)
- RBAC probing (HIGH)
- Anonymous request bursts (HIGH)
- pods/exec from internal (MEDIUM)

## Requirements

- Python 3.6+ (stdlib only, no external dependencies)
- Access to OpenShift/Kubernetes must-gather audit logs

## Documentation

- [Installation Guide](docs/installation.md)
- [Usage Examples](docs/usage.md)
- [Threat Patterns](docs/threat-patterns.md)

## Security Notice

⚠️ Audit logs contain sensitive information. This analyzer runs locally - logs never leave your machine.

## Project Status

**MVP Complete** - All core functionality implemented:
- ✅ Epic 0: Repository & Documentation
- ✅ Epic 1: Foundation (6 components)
- ✅ Epic 2: Intelligence Layer (5 components)
- ✅ Epic 3: Functional Capabilities (Core Queries + Threat Detection)

**Post-MVP Enhancements** (see memory):
- Whitelist known operators to reduce false positives
- Improve NLP pattern matching for colon-separated names
- Additional threat patterns
- Interactive query refinement

## License

MIT License - see LICENSE file
