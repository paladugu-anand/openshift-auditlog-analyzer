#!/usr/bin/env python3
"""
Resource Risk Classifier

Categorizes Kubernetes/OpenShift resources by security risk level based on:
- MITRE ATT&CK Containers Matrix
- Kubernetes RBAC privilege escalation research
- OpenShift security best practices
"""

class ResourceClassifier:
    """Classify resources by security risk level."""

    # CRITICAL: Direct cluster takeover, credential theft, or code execution
    CRITICAL_RESOURCES = {
        'secrets',
        'serviceaccounts/token',
        'clusterrolebindings',
        'rolebindings',
        'pods/exec',
        'pods/attach',
        'users/impersonate',
        'groups/impersonate',
        'serviceaccounts/impersonate',
        'mutatingwebhookconfigurations',
        'validatingwebhookconfigurations',
        'certificatesigningrequests',
    }

    # HIGH: Lateral movement, reconnaissance, infrastructure control
    HIGH_RESOURCES = {
        'configmaps',
        'applications.argoproj.io',
        'serviceaccounts',
        'clusterroles',
        'roles',
        'pods/ephemeralcontainers',
        'nodes',
        'daemonsets',
        'subscriptions.operators.coreos.com',
        'clusterserviceversions',
    }

    # MEDIUM: Reconnaissance, information gathering
    MEDIUM_RESOURCES = {
        'namespaces',
        'users',
        'groups',
        'pods/log',
        'services',
        'networkpolicies',
        'pods',
        'deployments',
        'statefulsets',
        'jobs',
        'cronjobs',
    }

    @classmethod
    def categorize(cls, resource: str) -> str:
        """
        Categorize resource by risk level.

        Args:
            resource: Resource name (e.g., "secrets", "pods/exec", "configmaps")

        Returns:
            Risk level: "CRITICAL", "HIGH", "MEDIUM", or "LOW"
        """
        if not resource:
            return "LOW"

        resource_lower = resource.lower()

        # Exact match first
        if resource_lower in cls.CRITICAL_RESOURCES:
            return "CRITICAL"
        if resource_lower in cls.HIGH_RESOURCES:
            return "HIGH"
        if resource_lower in cls.MEDIUM_RESOURCES:
            return "MEDIUM"

        # Partial matches for subresources
        for critical in cls.CRITICAL_RESOURCES:
            if '/' in critical and resource_lower.startswith(critical.split('/')[0]):
                # Check if subresource matches
                if critical.split('/')[1] in resource_lower:
                    return "CRITICAL"

        for high in cls.HIGH_RESOURCES:
            if '/' in high and resource_lower.startswith(high.split('/')[0]):
                if high.split('/')[1] in resource_lower:
                    return "HIGH"

        # Base resource matches (without subresources)
        base_resource = resource_lower.split('/')[0]
        if base_resource in cls.CRITICAL_RESOURCES:
            return "CRITICAL"
        if base_resource in cls.HIGH_RESOURCES:
            return "HIGH"
        if base_resource in cls.MEDIUM_RESOURCES:
            return "MEDIUM"

        return "LOW"

    @classmethod
    def is_sensitive(cls, resource: str) -> bool:
        """Check if resource is sensitive (CRITICAL or HIGH risk)."""
        risk = cls.categorize(resource)
        return risk in ["CRITICAL", "HIGH"]

    @classmethod
    def get_risk_description(cls, resource: str) -> str:
        """Get human-readable risk description."""
        risk = cls.categorize(resource)
        resource_lower = resource.lower()

        descriptions = {
            # CRITICAL
            'secrets': 'Contains passwords, tokens, certificates',
            'serviceaccounts/token': 'Generate authentication tokens',
            'clusterrolebindings': 'Cluster-wide privilege (cluster-admin)',
            'rolebindings': 'Namespace privilege escalation',
            'pods/exec': 'Execute commands in containers',
            'pods/attach': 'Attach to running containers',
            'users/impersonate': 'Act as other users',
            'groups/impersonate': 'Act as other groups',
            'serviceaccounts/impersonate': 'Act as service accounts',
            'mutatingwebhookconfigurations': 'Intercept ALL API calls',
            'validatingwebhookconfigurations': 'Inspect ALL API calls',
            'certificatesigningrequests': 'Generate certificates',

            # HIGH
            'configmaps': 'Often stores credentials',
            'applications.argoproj.io': 'ArgoCD apps (can deploy anything)',
            'serviceaccounts': 'Create privileged service accounts',
            'clusterroles': 'Create roles with escalate/bind',
            'roles': 'Create namespace roles',
            'pods/ephemeralcontainers': 'Debug containers (new attack vector)',
            'nodes': 'Drain, cordon, delete nodes',
            'daemonsets': 'Deploy to ALL nodes',
            'subscriptions.operators.coreos.com': 'Install operators',
            'clusterserviceversions': 'Operator management',
        }

        return descriptions.get(resource_lower, f"{risk} risk resource")
