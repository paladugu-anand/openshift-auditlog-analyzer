# Test Execution Log

Date: 2026-12-05
Cluster: api.cluster-kpnph.kpnph.sandbox2963.opentlc.com:6443

## Actors

- **kube:admin** - Cluster admin
- **lilo** - htpasswd non-admin user (password: password123)
- **Anonymous** - Unauthenticated
- **test-malicious-sa** - ServiceAccount (to be created)

## Test Execution

### Setup Phase

**Create test ServiceAccount:**
```bash
oc create serviceaccount test-malicious-sa -n default
```

---

## Scenario Execution

### Scenario 1: ClusterRoleBinding Creation (CRITICAL)
**Actor:** kube:admin  
**Time:** 2026-12-05 ~13:17 UTC  
**Action:** Created `clusterrolebinding/test-privesc-1796476635` granting cluster-admin to `test-suspicious-user`  
**Expected Detection:** CRITICAL - privilege escalation

### Scenario 2: Secret Enumeration (HIGH)
**Actor:** kube:admin  
**Time:** 2026-12-05 ~13:17-13:18 UTC  
**Action:** Accessed secrets in openshift-config namespace 15 times in 30 seconds  
**Expected Detection:** HIGH - secret enumeration (exceeded 10 in 300s threshold)

### Scenario 4: Pod Exec (MEDIUM)
**Actor:** kube:admin  
**Time:** 2026-12-05 ~13:18 UTC  
**Action:** Executed 3 commands in pod `console-54cfb748bd-9vbjn` in openshift-console namespace  
**Commands:** whoami, hostname, date  
**Expected Detection:** MEDIUM - pods/exec from internal IP

### Scenario 5: Normal Admin Baseline
**Actor:** kube:admin  
**Time:** 2026-12-05 ~13:18 UTC  
**Action:** Listed nodes, namespaces (normal admin activity)  
**Expected Detection:** No threats (baseline)

### Scenario 6: Resource Deletion Audit Trail
**Actor:** kube:admin  
**Time:** 2026-12-05 ~13:18 UTC  
**Action:** Created, accessed, then deleted `secret/test-audit-secret-1796476748` in default namespace  
**Expected Detection:** Timeline shows create (201), get (200), delete (200)

### Scenario 3: RBAC Reconnaissance (HIGH)
**Actor:** lilo (htpasswd non-admin)  
**Time:** 2026-12-05 ~13:19 UTC  
**Action:** Probed RBAC resources 75+ times (clusterroles, clusterrolebindings, roles)  
**Result:** All 403 Forbidden responses  
**Expected Detection:** HIGH - reconnaissance / 403 burst (exceeded 20 in 60s threshold)

### Scenario: Secret Access 403s
**Actor:** lilo  
**Time:** 2026-12-05 ~13:19 UTC  
**Action:** Attempted to list secrets in openshift-config  
**Result:** 403 Forbidden  
**Expected Detection:** Contributes to reconnaissance pattern

### Scenario: Anonymous Request Burst (HIGH)
**Actor:** system:anonymous  
**Time:** 2026-12-05 ~13:19 UTC  
**Action:** 25 unauthenticated API requests in parallel  
**Endpoint:** /api/v1/namespaces  
**Expected Detection:** HIGH - anonymous burst (exceeded 20 in 60s threshold)

---

## Summary

**Scenarios Executed:**
- ✅ ClusterRoleBinding creation (CRITICAL) - kube:admin
- ✅ Secret enumeration (HIGH) - kube:admin
- ✅ RBAC reconnaissance (HIGH) - lilo
- ✅ Pod exec (MEDIUM) - kube:admin
- ✅ Normal baseline - kube:admin
- ✅ Resource deletion audit - kube:admin
- ✅ Anonymous burst (HIGH) - system:anonymous

**Actors Used:**
- kube:admin (cluster admin)
- lilo (htpasswd non-admin, no permissions)
- system:anonymous (unauthenticated)

**ServiceAccount Created:**
- test-malicious-sa (not yet used)

**Next Steps:**
1. Wait 30 seconds for audit to flush
2. Collect must-gather
3. Run analyzer with detection queries
4. Verify all patterns detected

