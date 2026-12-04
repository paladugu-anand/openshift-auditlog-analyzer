# Installation Guide

## Prerequisites

- Claude Code (CLI, Desktop, or VS Code extension)
- Python 3.6+ (for future implementation)
- Git

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/paladugu-anand/openshift-auditlog-analyzer.git
cd openshift-auditlog-analyzer
```

### 2. Symlink to Claude Skills Directory

```bash
ln -s $(pwd) ~/.claude/skills/openshift-auditlog-analyzer
```

### 3. Verify Installation

```bash
claude skills list
```

You should see `openshift-auditlog-analyzer` in the output.

### 4. Test the Skill

```bash
claude chat
```

In the chat:
```
You: I need help analyzing audit logs
```

Claude should recognize the trigger and load the skill.

## Troubleshooting

### Skill Not Showing Up

**Check symlink:**
```bash
ls -la ~/.claude/skills/
```

Should show: `openshift-auditlog-analyzer -> /path/to/openshift-auditlog-analyzer`

**Re-create symlink:**
```bash
rm ~/.claude/skills/openshift-auditlog-analyzer
ln -s /full/path/to/openshift-auditlog-analyzer ~/.claude/skills/openshift-auditlog-analyzer
```

### Triggers Not Working

The skill triggers on these keywords:
- "audit log"
- "who accessed"
- "who deleted"
- "what did"
- "detect threat"
- "security investigation"

Use these in your query to activate the skill.

## Uninstallation

```bash
rm ~/.claude/skills/openshift-auditlog-analyzer
```

The skill will no longer load in Claude.

## Next Steps

See [Usage Guide](usage.md) for example queries.
