#!/usr/bin/env python3
"""
Test privilege escalation detection logic.

Shows how different scenarios are categorized.
"""

class MockEvent:
    def __init__(self, actor, resource, verb, response_code, namespace=None, resource_name=None):
        self.actor = actor
        self.resource = resource
        self.verb = verb
        self.response_code = response_code
        self.namespace = namespace
        self.resource_name = resource_name


def is_human_actor(actor):
    """Determine if actor is human vs service account."""
    if not actor:
        return False
    if actor.startswith('system:serviceaccount:'):
        return False
    if actor.startswith('system:'):
        return False
    return True


def categorize_privilege_escalation(event):
    """Categorize privilege escalation risk."""

    if event.resource not in ['clusterrolebindings', 'rolebindings']:
        return None

    if event.verb != 'create' or event.response_code != 201:
        return None

    is_human = is_human_actor(event.actor)

    if event.resource == 'clusterrolebindings':
        if is_human:
            severity = 'CRITICAL'
            reason = 'Human actor granting cluster-wide permissions'
        else:
            severity = 'HIGH'
            reason = 'Cluster-wide binding (review if legitimate operator)'
        scope = 'cluster-wide'
    else:
        if is_human:
            severity = 'HIGH'
            reason = 'Human actor granting namespace permissions'
        else:
            severity = 'MEDIUM'
            reason = 'Namespace-scoped binding'
        scope = f'namespace: {event.namespace}'

    return {
        'severity': severity,
        'reason': reason,
        'scope': scope,
        'is_human': is_human
    }


# Test scenarios
test_cases = [
    {
        'name': 'Human creates ClusterRoleBinding',
        'event': MockEvent(
            actor='kube:admin',
            resource='clusterrolebindings',
            verb='create',
            response_code=201,
            resource_name='test-privesc'
        ),
        'expected': 'CRITICAL'
    },
    {
        'name': 'Regular user creates ClusterRoleBinding',
        'event': MockEvent(
            actor='user@company.com',
            resource='clusterrolebindings',
            verb='create',
            response_code=201,
            resource_name='attacker-binding'
        ),
        'expected': 'CRITICAL'
    },
    {
        'name': 'Operator creates ClusterRoleBinding',
        'event': MockEvent(
            actor='system:serviceaccount:openshift-operator:olm-operator',
            resource='clusterrolebindings',
            verb='create',
            response_code=201,
            resource_name='operator-binding'
        ),
        'expected': 'HIGH'
    },
    {
        'name': 'Human creates RoleBinding',
        'event': MockEvent(
            actor='kube:admin',
            resource='rolebindings',
            verb='create',
            response_code=201,
            namespace='production',
            resource_name='app-admin'
        ),
        'expected': 'HIGH'
    },
    {
        'name': 'ServiceAccount creates RoleBinding',
        'event': MockEvent(
            actor='system:serviceaccount:default:builder',
            resource='rolebindings',
            verb='create',
            response_code=201,
            namespace='my-app',
            resource_name='builder-binding'
        ),
        'expected': 'MEDIUM'
    },
    {
        'name': 'System component creates ClusterRoleBinding',
        'event': MockEvent(
            actor='system:kube-controller-manager',
            resource='clusterrolebindings',
            verb='create',
            response_code=201,
            resource_name='system-binding'
        ),
        'expected': 'HIGH'
    },
]

print("=" * 80)
print("PRIVILEGE ESCALATION DETECTION - TEST SCENARIOS")
print("=" * 80)
print()

for idx, test in enumerate(test_cases, 1):
    print(f"TEST {idx}: {test['name']}")
    print("-" * 80)

    event = test['event']
    result = categorize_privilege_escalation(event)

    if result:
        print(f"  Actor: {event.actor}")
        print(f"  Resource: {event.resource}")
        print(f"  Severity: {result['severity']}")
        print(f"  Is Human: {result['is_human']}")
        print(f"  Scope: {result['scope']}")
        print(f"  Reason: {result['reason']}")

        # Check if matches expected
        if result['severity'] == test['expected']:
            print(f"  ✅ PASS (matches expected: {test['expected']})")
        else:
            print(f"  ❌ FAIL (expected {test['expected']}, got {result['severity']})")
    else:
        print(f"  No detection")

    print()

print("=" * 80)
print("SUMMARY")
print("=" * 80)
print()
print("Risk Matrix:")
print("  ClusterRoleBinding + Human → CRITICAL")
print("  ClusterRoleBinding + SA    → HIGH")
print("  RoleBinding + Human        → HIGH")
print("  RoleBinding + SA           → MEDIUM")
