# Consistent Output Format - Before & After

## **BEFORE (Inconsistent):**

```
🔴 CRITICAL: 1 finding(s)

1. kube:admin created clusterrolebindings
   Actor: kube:admin
   Count: 3
   resource: clusterrolebindings          ← lowercase, raw field name
   resource_name: unknown
   scope: cluster-wide
   is_human_actor: True                   ← Internal field exposed
   risk_reason: ...

🟠 HIGH: 1 finding(s)

1. 20 RBAC permission probes in 1 minute
   Actor: lilo
   Count: 440
   # NO other fields shown! ← Inconsistent!
```

---

## **AFTER (Consistent):**

All findings now show fields in **priority order**:

```
🔴 CRITICAL: 1 finding(s)

1. kube:admin created clusterrolebindings
   Actor: kube:admin
   Count: 3
   Pattern: clusterrolebinding_creation   ← Always shown first
   Scope: cluster-wide                    ← Always shown if present
   Risk: Human actor granting...          ← Clearer label
   Resource: clusterrolebindings          ← Proper capitalization
   Name: test-privesc-1796476635          ← Consistent naming

🟠 HIGH: 1 finding(s)

1. 20 RBAC permission probes in 1 minute
   Actor: lilo
   Count: 440
   Pattern: reconnaissance                ← Now shown!
   # Pattern-specific fields here

🟡 MEDIUM: 1 finding(s)

1. ServiceAccount created rolebindings
   Actor: system:serviceaccount:...
   Count: 6
   Pattern: rolebinding_creation          ← Consistent with above
   Scope: namespace: openshift-...        ← Same field ordering
   Risk: Namespace-scoped binding         ← Same label format
   Resource: rolebindings
   Name: system:deployers
```

---

## **Standard Field Order:**

**Always shown (if present):**
1. Title (finding description)
2. Actor
3. Count (if > 1)
4. Pattern
5. Scope
6. Risk (renamed from risk_reason)
7. Resource
8. Name (renamed from resource_name)
9. Resource Risk (for external IP findings)
10. Other pattern-specific fields

**Hidden fields** (internal use):
- `is_human_actor`
- `threshold`
- `window`
- `suppressed`
- `behavior_pattern`
- `behavior_confidence`

---

## **Benefits:**

✅ All findings show **same core fields** in **same order**  
✅ Labels are **user-friendly** ("Risk" vs "risk_reason")  
✅ **Internal fields hidden** from user output  
✅ **Easy to scan** - same structure every time  
✅ **Professional appearance** - consistent capitalization
