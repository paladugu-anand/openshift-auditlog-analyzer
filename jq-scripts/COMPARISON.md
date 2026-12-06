# jq Scripts vs Python Analyzer - Performance Comparison

## Test Results

### Test 1: Find External IPs
```
jq:     48 seconds  →  503 events (all resources from external IPs)
Python: 5m 3s       →  102 events (secrets only from external IPs)

Winner: jq (6x faster, more comprehensive)
```

### Test 2: Find Privilege Escalation
```
jq:     1m 0s       →  25 events (ClusterRoleBinding creation)
Python: 4m 16s      →  443 events (3 CRBs + 440 RBAC permission probes)

Winner: Mixed (jq 4x faster, Python 18x more comprehensive)
```

## Conclusions

**jq excels at:**
- Simple, direct filters
- Speed (4-6x faster)
- Specific resource queries
- When you know exactly what you're looking for

**Python analyzer excels at:**
- Complex pattern detection (RBAC probes, bursts, velocity)
- Behavioral analysis (operator vs attacker)
- Multiple related patterns in one query
- Accumulating counts across patterns

## Recommendation

**Use jq for:**
- Quick lookups ("who accessed X?", "show me external IPs")
- Known simple patterns
- When speed matters
- Power users comfortable with scripts

**Use Python analyzer for:**
- Investigation ("find all threats")
- Velocity patterns (enumeration, reconnaissance)
- Behavioral filtering (suppress legitimate operators)
- Natural language queries
- Non-technical users

## Best Approach: Hybrid

Keep both! Use the right tool for the job:
- 70% of queries → jq (simple, fast)
- 30% of queries → Python (complex patterns, behavioral analysis)
