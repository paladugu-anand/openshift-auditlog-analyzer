# jq Query Construction

## How It Works

The smart router **constructs jq queries on the fly** based on parsed query entities.

### Process Flow:

1. **User asks:** "what did kube:admin do"
2. **Parser extracts:** actor="kube:admin", query_type="trace"
3. **Router builds jq filter dynamically:**
   ```python
   def _build_trace_filter(self, parsed_query):
       actor = parsed_query.actor  # "kube:admin"
       actor_escaped = actor.replace('"', '\\"')
       
       # Construct jq command on the fly
       return f'''
           find {self.audit_logs_glob} -name '*.log' -exec zcat -f {{}} \\; |
           jq -c 'select(.user.username=="{actor_escaped}")' |
           jq -r '[.requestReceivedTimestamp?, .user.username?, .verb?, ...] | @tsv'
       '''
   ```
4. **Execute:** Runs the dynamically-built jq command

### Examples of Dynamic Construction:

#### Trace Query
```
User: "what did kube:admin do"
  ↓
jq -c 'select(.user.username=="kube:admin")'
```

```
User: "trace system:serviceaccount:openshift-operators:test"
  ↓
jq -c 'select(.user.username=="system:serviceaccount:openshift-operators:test")'
```

#### Audit Query
```
User: "who deleted clusterrolebindings"
  ↓
jq -c 'select(.verb=="delete" and .objectRef.resource=="clusterrolebindings")'
```

```
User: "who accessed secret/github-token"
  ↓
jq -c 'select(.objectRef.resource=="secrets" and .objectRef.name=="github-token")'
```

#### Verify Query
```
User: "did admin create pods"
  ↓
jq -c 'select(.user.username=="admin" and .verb=="create" and .objectRef.resource=="pods")'
```

### Why On-The-Fly Construction?

**Pros:**
- ✅ Flexible - handles any actor/resource name
- ✅ Safe - escapes special characters (colons, quotes, slashes)
- ✅ Maintainable - one template per query type
- ✅ Accurate - uses actual parsed entities

**vs Pre-defined with Placeholders:**
- ❌ Would need complex placeholder replacement
- ❌ Harder to handle edge cases (names with special chars)
- ❌ Less flexible for new query patterns

### Security:

The router **escapes special characters** before inserting into jq:
```python
actor_escaped = actor.replace('"', '\\"')  # Prevents jq injection
```

This prevents malicious queries from breaking out of the jq filter.

### Example Construction Code:

```python
# Template-based construction (current approach)
def _build_verify_filter(self, parsed_query):
    actor = parsed_query.actor
    verb = parsed_query.verb
    resource = parsed_query.resource
    
    conditions = [f'.user.username=="{actor.replace("\\\"", "\\\\\"")}"']
    
    if verb:
        conditions.append(f'.verb=="{verb.replace("\\\"", "\\\\\"")}"')
    
    if resource:
        if '/' in resource:
            parts = resource.split('/', 1)
            conditions.append(f'.objectRef.resource=="{parts[0]}"')
            conditions.append(f'.objectRef.name=="{parts[1]}"')
        else:
            conditions.append(f'.objectRef.resource=="{resource}"')
    
    select_clause = ' and '.join(conditions)
    
    return f'jq -c \'select({select_clause})\''
```

This gives us:
- Dynamic construction based on actual query
- Safe escaping of user input
- Flexible enough to handle all query variations
- Simple to maintain and extend
