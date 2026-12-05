# Scenario-Based Testing Guide

Test the analyzer with real malicious-like activities in your cluster.

## Prerequisites

- Access to an OpenShift cluster
- Cluster admin privileges (for some scenarios)
- Ability to collect must-gather audit logs

## Testing Workflow

1. Perform activity in cluster
2. Collect must-gather with audit logs
3. Run analyzer queries
4. Verify detection

---

## Scenario 1: External IP Accessing Secrets (CRITICAL)

### Setup
Access cluster API from external IP (outside VPN/cluster network).

### Activity
```bash
# From external network (home, coffee shop, etc.)
export KUBECONFIG=/path/to/kubeconfig

# Try to access secrets
oc get secrets -n openshift-config
oc get secret pull-secret -n openshift-config
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/external-ip-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/external-ip-test "detect threats"
python3 src/analyzer.py /tmp/external-ip-test "find external IP access"
python3 src/analyzer.py /tmp/external-ip-test "did anyone access secrets from external IP?"
```

### Expected Result
- **CRITICAL** finding: External IP accessing secrets
- Shows your external IP address
- Lists secrets accessed
- Response code (200 if allowed, 403 if denied)

---

## Scenario 2: Secret Enumeration (HIGH)

### Setup
Create script to rapidly enumerate secrets.

### Activity
```bash
# Create enumeration script
cat > enumerate-secrets.sh <<'EOF'
#!/bin/bash
for ns in $(oc get namespaces -o name | cut -d/ -f2); do
  echo "Enumerating secrets in $ns"
  oc get secrets -n $ns 2>/dev/null
done
EOF

chmod +x enumerate-secrets.sh

# Run enumeration (creates velocity burst)
./enumerate-secrets.sh
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/secret-enum-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/secret-enum-test "detect threats"
python3 src/analyzer.py /tmp/secret-enum-test "detect secret enumeration"
python3 src/analyzer.py /tmp/secret-enum-test "what did user <your-username> do?"
```

### Expected Result
- **HIGH** finding: Secret enumeration detected
- Count of secret accesses in 5-minute window
- Number of unique secrets accessed
- Exceeds threshold (10 in 300 seconds)

---

## Scenario 3: Privilege Escalation Attempt (CRITICAL)

### Setup
Try to create cluster-admin ClusterRoleBinding (will fail unless you're admin).

### Activity
```bash
# Attempt to create cluster-admin binding
oc create clusterrolebinding test-admin \
  --clusterrole=cluster-admin \
  --user=test-user

# If you're admin, it succeeds (detected as CRITICAL)
# If not, you get 403 (detected as reconnaissance)
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/privesc-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/privesc-test "detect threats"
python3 src/analyzer.py /tmp/privesc-test "find privilege escalation"
python3 src/analyzer.py /tmp/privesc-test "who created clusterrolebindings?"
```

### Expected Result
- **CRITICAL** finding: ClusterRoleBinding creation (if succeeded)
- Shows binding name and who created it
- **HIGH** finding: RBAC reconnaissance (if 403)

---

## Scenario 4: Reconnaissance / Permission Probing (HIGH)

### Setup
Probe cluster permissions (generates 403 bursts).

### Activity
```bash
# Create probing script
cat > probe-permissions.sh <<'EOF'
#!/bin/bash
# Rapid permission probing
for resource in secrets configmaps pods nodes namespaces clusterroles clusterrolebindings; do
  for i in {1..5}; do
    oc get $resource --all-namespaces 2>/dev/null
    sleep 1
  done
done
EOF

chmod +x probe-permissions.sh

# Run as non-admin user to generate 403s
./probe-permissions.sh
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/recon-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/recon-test "detect threats"
python3 src/analyzer.py /tmp/recon-test "detect reconnaissance"
python3 src/analyzer.py /tmp/recon-test "what did user <your-username> do?"
```

### Expected Result
- **HIGH** finding: Permission reconnaissance (403 burst)
- Count of 403 responses in 1-minute window
- Resources probed breakdown
- Exceeds threshold (20 in 60 seconds)

---

## Scenario 5: pods/exec from External IP (CRITICAL)

### Setup
Execute command in pod from external network.

### Activity
```bash
# From external network
export KUBECONFIG=/path/to/kubeconfig

# Try to exec into a pod
oc exec -n openshift-console deployment/console -- whoami
oc exec -n openshift-monitoring statefulset/prometheus-k8s -- ls /
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/exec-external-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/exec-external-test "detect threats"
python3 src/analyzer.py /tmp/exec-external-test "find pods exec operations"
python3 src/analyzer.py /tmp/exec-external-test "did anyone exec from external IP?"
```

### Expected Result
- **CRITICAL** finding: pods/exec from external IP
- Shows external IP address
- Lists pods accessed
- Response code (200 if allowed, 403 if blocked)

---

## Scenario 6: Anonymous Request Burst (HIGH)

### Setup
Make unauthenticated requests to cluster API.

### Activity
```bash
# Get cluster API endpoint
API_URL=$(oc whoami --show-server)

# Make anonymous requests (no authentication)
for i in {1..25}; do
  curl -k ${API_URL}/api/v1/namespaces &
done
wait
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/anon-burst-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/anon-burst-test "detect threats"
python3 src/analyzer.py /tmp/anon-burst-test "detect anonymous access"
```

### Expected Result
- **HIGH** finding: Anonymous request burst
- Count of anonymous requests in window
- All should be 401/403 responses
- Exceeds threshold (20 in 60 seconds)

---

## Scenario 7: Timeline Verification

### Setup
Access specific resource at known times.

### Activity
```bash
# Note the time
date

# Access a specific secret multiple times
oc get secret pull-secret -n openshift-config
sleep 60
oc get secret pull-secret -n openshift-config
sleep 60
oc get secret pull-secret -n openshift-config

# Note the time again
date
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/timeline-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/timeline-test "when was secret/pull-secret last accessed?"
python3 src/analyzer.py /tmp/timeline-test "timeline for secret/pull-secret"
python3 src/analyzer.py /tmp/timeline-test "what did user <your-username> do?"
```

### Expected Result
- Shows last access time matching your activity
- Timeline with 3+ access events
- Timestamps matching your noted times

---

## Scenario 8: Resource Deletion Tracking

### Setup
Create and delete a test resource.

### Activity
```bash
# Create test secret
oc create secret generic test-delete-secret \
  --from-literal=key=value \
  -n default

# Delete it
oc delete secret test-delete-secret -n default
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/delete-test
```

### Test Detection
```bash
python3 src/analyzer.py /tmp/delete-test "who deleted secret/test-delete-secret?"
python3 src/analyzer.py /tmp/delete-test "did user <your-username> delete secrets?"
python3 src/analyzer.py /tmp/delete-test "what did user <your-username> do?"
```

### Expected Result
- Shows you deleted the secret
- Timestamp of deletion
- Response code 200 (success)

---

## Combined Scenario: Full Attack Simulation

### Setup
Simulate complete attack chain.

### Activity (from external IP)
```bash
# 1. Reconnaissance - probe permissions
for i in {1..25}; do oc get clusterroles 2>/dev/null; done

# 2. Secret enumeration
for ns in $(oc get ns -o name | cut -d/ -f2 | head -10); do
  oc get secrets -n $ns
done

# 3. Try privilege escalation
oc create clusterrolebinding attacker-admin \
  --clusterrole=cluster-admin \
  --user=attacker

# 4. Try pod exec
oc exec -n default pod/some-pod -- whoami
```

### Collect Audit Logs
```bash
oc adm must-gather --dest-dir=/tmp/attack-chain-test
```

### Test Detection
```bash
# Detect all threats
python3 src/analyzer.py /tmp/attack-chain-test "detect threats"

# Check specific patterns
python3 src/analyzer.py /tmp/attack-chain-test "find external IP access"
python3 src/analyzer.py /tmp/attack-chain-test "detect secret enumeration"
python3 src/analyzer.py /tmp/attack-chain-test "find privilege escalation"

# Trace attacker activity
python3 src/analyzer.py /tmp/attack-chain-test "what did user <your-username> do?"
```

### Expected Result
- Multiple CRITICAL and HIGH findings
- Complete attack timeline visible
- All malicious patterns detected

---

## Tips for Testing

1. **External IP Testing**: Use VPN disconnect, home network, or mobile hotspot
2. **Timing**: Wait 5-10 minutes after activity before collecting must-gather
3. **Cleanup**: Delete test resources after testing
4. **Permissions**: Some scenarios require cluster-admin, others work as regular user
5. **Whitelist**: Remember your legitimate activity will also be detected - this is expected

## Validation Checklist

- [ ] External IP access detected
- [ ] Secret enumeration detected (velocity-based)
- [ ] ClusterRoleBinding creation detected
- [ ] 403 reconnaissance bursts detected
- [ ] pods/exec from external IP detected
- [ ] Timeline queries show accurate timestamps
- [ ] Resource deletion tracked correctly
- [ ] Combined attack chain fully visible

## Next Steps

After validation:
- Add legitimate operators to whitelist (see memory notes)
- Tune thresholds if needed
- Document false positives
