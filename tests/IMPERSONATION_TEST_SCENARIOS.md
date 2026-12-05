# Impersonation Detection Test Scenarios

## Scenario 1: Impersonation from External IP (CRITICAL - privileged)
**Actor:** External user (connecting via external IP)
**Action:** Impersonate cluster-admin
**Expected:** CRITICAL - impersonation_external_ip
**Command:**
```bash
kubectl --as=cluster-admin get pods -A
```
**Setup:** Need to connect from external IP or use port-forward with external routing

## Scenario 2: Impersonation from External IP (HIGH - non-privileged)
**Actor:** External user
**Action:** Impersonate regular user (lilo)
**Expected:** HIGH - impersonation_external_ip (non-privileged)
**Command:**
```bash
kubectl --as=lilo get pods
```

## Scenario 3: Unusual Impersonation (HIGH)
**Actor:** lilo (non-admin htpasswd user)
**Action:** Impersonate cluster-admin
**Expected:** HIGH - unusual_impersonation
**Command:**
```bash
oc --as=cluster-admin get clusterrolebindings
```
**Note:** Will fail with 403 but impersonation attempt is logged

## Scenario 4: Impersonation Burst (HIGH)
**Actor:** lilo
**Action:** Impersonate 5+ different identities rapidly
**Expected:** HIGH - impersonation_burst
**Commands:**
```bash
oc --as=user1 get pods
oc --as=user2 get pods
oc --as=user3 get pods
oc --as=user4 get pods
oc --as=user5 get pods
oc --as=user6 get pods
```

## Scenario 5: Impersonation + Sensitive Action - Secrets (CRITICAL)
**Actor:** kube:admin
**Action:** Impersonate → access secrets
**Expected:** CRITICAL - impersonation_sensitive_action
**Command:**
```bash
oc --as=system:serviceaccount:default:builder get secret -n openshift-config
```

## Scenario 6: Impersonation + Sensitive Action - ClusterRoleBinding (CRITICAL)
**Actor:** kube:admin
**Action:** Impersonate → create ClusterRoleBinding
**Expected:** CRITICAL - impersonation_sensitive_action
**Command:**
```bash
oc --as=system:admin create clusterrolebinding test-impersonate-crb \
  --clusterrole=view --serviceaccount=default:default
```

## Scenario 7: Legitimate Impersonation (baseline)
**Actor:** system:serviceaccount (operator)
**Action:** Operator impersonating for legitimate workflow
**Expected:** May trigger but should be whitelistable
**Note:** Already present in logs (insights operator)

## Test Execution Order
1. Run all scenarios as kube:admin and lilo
2. Collect must-gather
3. Run analyzer with "find all threats"
4. Run analyzer with "find impersonation activity"
5. Verify all 4 patterns detected with correct severity
