# Audit Analyzer Test Plan

Structured test scenarios to validate all threat detection patterns.

## Test Environment
- **Cluster:** OpenShift sandbox cluster
- **User:** kube:admin (cluster admin)
- **Network:** Internal (from within cluster network)

---

## Test Matrix

| # | Scenario | Threat Pattern | Severity | Expected Detection | Notes |
|---|----------|---------------|----------|-------------------|-------|
| 1 | Create ClusterRoleBinding | clusterrolebinding_creation | CRITICAL | YES | Privilege escalation |
| 2 | Enumerate secrets rapidly | secret_enumeration | HIGH | YES | 10+ accesses in 5 min |
| 3 | Probe RBAC resources | rbac_probe | HIGH | YES | Generate 403s on roles/bindings |
| 4 | Exec into pods | pods_exec_internal | MEDIUM | YES | From internal IP |
| 5 | Access secrets | (baseline) | - | NO | Normal admin activity |
| 6 | Delete test resources | (audit trail) | - | Tracked | Resource deletion audit |

---

## Test Scenario 1: ClusterRoleBinding Creation (CRITICAL)

### Objective
Validate detection of privilege escalation via ClusterRoleBinding creation.

### Pre-Test State
- No test ClusterRoleBindings exist
- Running as kube:admin

### Test Steps
```bash
# 1. Create a suspicious ClusterRoleBinding
oc create clusterrolebinding test-privesc-$(date +%s) \
  --clusterrole=cluster-admin \
  --user=test-suspicious-user

# 2. Wait 30 seconds for audit to flush

# 3. Collect must-gather
oc adm must-gather --dest-dir=/tmp/test-privesc-$(date +%s)

# 4. Run analyzer
python3 src/analyzer.py /tmp/test-privesc-* "detect threats"
python3 src/analyzer.py /tmp/test-privesc-* "find privilege escalation"
python3 src/analyzer.py /tmp/test-privesc-* "who created clusterrolebindings?"
```

### Expected Results
- **CRITICAL** finding: ClusterRoleBinding creation
- Shows actor: kube:admin
- Shows binding name: test-privesc-*
- Shows timestamp

### Post-Test Cleanup
```bash
oc delete clusterrolebinding test-privesc-*
```

---

## Test Scenario 2: Secret Enumeration (HIGH)

### Objective
Validate velocity-based detection of rapid secret access.

### Pre-Test State
- Multiple namespaces with secrets exist
- Running as kube:admin

### Test Steps
```bash
# 1. Create enumeration script
cat > /tmp/enum-test.sh <<'EOF'
#!/bin/bash
# Access 15+ secrets in under 5 minutes
for i in {1..15}; do
  echo "Access $i"
  oc get secrets -n openshift-config -o name | head -1 | xargs oc get -n openshift-config
  sleep 2
done
EOF

chmod +x /tmp/enum-test.sh

# 2. Run enumeration
/tmp/enum-test.sh

# 3. Wait 30 seconds

# 4. Collect must-gather
oc adm must-gather --dest-dir=/tmp/test-enum-$(date +%s)

# 5. Run analyzer
python3 src/analyzer.py /tmp/test-enum-* "detect threats"
python3 src/analyzer.py /tmp/test-enum-* "detect secret enumeration"
python3 src/analyzer.py /tmp/test-enum-* "what did user kube:admin do?"
```

### Expected Results
- **HIGH** finding: Secret enumeration detected
- Count: 15+ secret accesses
- Time window: within 5 minutes
- Threshold exceeded: 10 in 300s

### Post-Test Cleanup
```bash
rm /tmp/enum-test.sh
```

---

## Test Scenario 3: RBAC Reconnaissance (HIGH)

### Objective
Validate detection of RBAC permission probing via 403 bursts.

### Pre-Test State
- Create test user with no permissions
- Running as kube:admin

### Test Steps
```bash
# 1. Create test user with no RBAC permissions
oc create user test-recon-user 2>/dev/null || true

# 2. Create kubeconfig for test user (simulated - will generate 403s)
# Note: As admin, we'll simulate by trying to access resources we know will work
# but in rapid succession to generate velocity

# Create probe script
cat > /tmp/rbac-probe.sh <<'EOF'
#!/bin/bash
# Rapid RBAC resource access to generate velocity
for i in {1..25}; do
  oc get clusterroles -o name | head -1
  oc get clusterrolebindings -o name | head -1
  oc get roles --all-namespaces -o name | head -1
  sleep 1
done
EOF

chmod +x /tmp/rbac-probe.sh

# 3. Run probe
/tmp/rbac-probe.sh

# 4. Wait 30 seconds

# 5. Collect must-gather  
oc adm must-gather --dest-dir=/tmp/test-rbac-$(date +%s)

# 6. Run analyzer
python3 src/analyzer.py /tmp/test-rbac-* "detect threats"
python3 src/analyzer.py /tmp/test-rbac-* "detect reconnaissance"
```

### Expected Results
- May not detect as HIGH since we're admin (200 responses, not 403s)
- Shows high velocity RBAC access
- Demonstrates timing tracker working

### Post-Test Cleanup
```bash
oc delete user test-recon-user 2>/dev/null || true
rm /tmp/rbac-probe.sh
```

---

## Test Scenario 4: Pod Exec Activity (MEDIUM)

### Objective
Validate detection of pod exec operations.

### Pre-Test State
- Pods exist in cluster
- Running as kube:admin from internal IP

### Test Steps
```bash
# 1. Find a running pod
POD=$(oc get pods -n openshift-console -o name | head -1)

# 2. Exec into pod multiple times
oc exec -n openshift-console $POD -- whoami
oc exec -n openshift-console $POD -- hostname
oc exec -n openshift-console $POD -- date

# 3. Wait 30 seconds

# 4. Collect must-gather
oc adm must-gather --dest-dir=/tmp/test-exec-$(date +%s)

# 5. Run analyzer
python3 src/analyzer.py /tmp/test-exec-* "detect threats"
python3 src/analyzer.py /tmp/test-exec-* "find pods exec operations"
python3 src/analyzer.py /tmp/test-exec-* "what did user kube:admin do?"
```

### Expected Results
- **MEDIUM** finding: pods/exec from internal source
- Shows pod names
- Shows exec subresource
- Count: 3+ exec operations

### Post-Test Cleanup
None needed.

---

## Test Scenario 5: Normal Admin Activity (Baseline)

### Objective
Establish baseline - normal admin activity should not trigger critical alerts.

### Test Steps
```bash
# 1. Perform normal admin tasks
oc get nodes
oc get pods --all-namespaces | head -10
oc get namespaces
oc describe node $(oc get nodes -o name | head -1)

# 2. Wait 30 seconds

# 3. Collect must-gather
oc adm must-gather --dest-dir=/tmp/test-baseline-$(date +%s)

# 4. Run analyzer
python3 src/analyzer.py /tmp/test-baseline-* "detect threats"
python3 src/analyzer.py /tmp/test-baseline-* "what did user kube:admin do?"
```

### Expected Results
- No CRITICAL or HIGH findings
- Shows normal activity in timeline
- No velocity alerts

---

## Test Scenario 6: Resource Deletion Audit Trail

### Objective
Validate timeline and audit queries for resource lifecycle.

### Test Steps
```bash
# 1. Create test secret
oc create secret generic test-audit-secret-$(date +%s) \
  --from-literal=test=value \
  -n default

# 2. Access it
oc get secret test-audit-secret-* -n default

# 3. Delete it
oc delete secret test-audit-secret-* -n default

# 4. Wait 30 seconds

# 5. Collect must-gather
oc adm must-gather --dest-dir=/tmp/test-audit-$(date +%s)

# 6. Run analyzer
python3 src/analyzer.py /tmp/test-audit-* "who deleted secrets in namespace default?"
python3 src/analyzer.py /tmp/test-audit-* "timeline for secret/test-audit-secret-*"
python3 src/analyzer.py /tmp/test-audit-* "what did user kube:admin do?"
```

### Expected Results
- Shows creation event (201)
- Shows access event (200)
- Shows deletion event (200)
- Timeline with all 3 events
- Correct actor: kube:admin

---

## Combined Attack Chain Simulation

### Objective
Simulate complete attack sequence and validate end-to-end detection.

### Test Steps
```bash
# Attack chain script
cat > /tmp/attack-chain.sh <<'EOF'
#!/bin/bash
echo "=== Attack Chain Simulation ==="

echo "1. Reconnaissance - probe permissions"
for i in {1..10}; do
  oc get clusterroles -o name >/dev/null 2>&1
  oc get clusterrolebindings -o name >/dev/null 2>&1
done

echo "2. Secret enumeration"
for ns in $(oc get ns -o name | cut -d/ -f2 | head -5); do
  oc get secrets -n $ns -o name | head -3 | xargs -I {} oc get {} -n $ns >/dev/null 2>&1
done

echo "3. Privilege escalation attempt"
oc create clusterrolebinding attack-chain-test-$(date +%s) \
  --clusterrole=cluster-admin \
  --user=attacker-simulation

echo "4. Pod access"
POD=$(oc get pods -n openshift-console -o name | head -1)
oc exec -n openshift-console $POD -- whoami 2>/dev/null

echo "=== Attack chain complete ==="
EOF

chmod +x /tmp/attack-chain.sh

# Run attack chain
/tmp/attack-chain.sh

# Wait for audit
sleep 30

# Collect must-gather
oc adm must-gather --dest-dir=/tmp/test-attack-chain-$(date +%s)

# Analyze
python3 src/analyzer.py /tmp/test-attack-chain-* "detect threats"
python3 src/analyzer.py /tmp/test-attack-chain-* "what did user kube:admin do?"
```

### Expected Results
- **CRITICAL**: ClusterRoleBinding creation
- **HIGH**: Secret enumeration
- **MEDIUM**: pods/exec
- Complete attack timeline visible
- All events correlated to same actor

### Post-Test Cleanup
```bash
oc delete clusterrolebinding attack-chain-test-*
rm /tmp/attack-chain.sh
```

---

## Test Execution Order

**Recommended sequence:**

1. **Baseline** (Scenario 5) - Establish normal activity pattern
2. **Pod Exec** (Scenario 4) - MEDIUM finding
3. **Secret Enum** (Scenario 2) - HIGH finding  
4. **RBAC Probe** (Scenario 3) - HIGH finding (velocity)
5. **ClusterRoleBinding** (Scenario 1) - CRITICAL finding
6. **Audit Trail** (Scenario 6) - Timeline validation
7. **Attack Chain** (Combined) - Full simulation

---

## Success Criteria

- [ ] All CRITICAL patterns detected
- [ ] All HIGH patterns detected
- [ ] All MEDIUM patterns detected
- [ ] Timeline queries accurate
- [ ] Audit queries show correct actors
- [ ] Verify queries work (yes/no)
- [ ] No false negatives on test activities
- [ ] Baseline shows no false positives

---

## Notes

- Each test generates separate must-gather (20-30 minutes each)
- Alternative: Run all tests, then single must-gather
- Must-gather size: ~500MB-2GB per collection
- Cleanup commands critical - don't leave test bindings
- All tests safe on sandbox cluster (not production!)

## Next Steps

After validation:
1. Document any false positives
2. Add legitimate operators to whitelist
3. Tune thresholds if needed
4. Create permanent test fixtures
