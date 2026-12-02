"""Checks per inspection category (sections 25.1 A-G). Telemetry convention: an evidence record with
event_type "inspect.<category>.<check>.pass|fail" attests that check's result."""

CATALOG: dict[str, list[str]] = {
    "infrastructure": ["unauthorized_config_changes", "iam_roles_permissions", "exposed_services_network_config",
                       "firewall_security_group_changes", "unexpected_resources", "iac_changes",
                       "infrastructure_integrity"],
    "identity": ["affected_accounts_review", "unauthorized_privilege_escalation", "credential_rotation_verified",
                 "active_sessions_tokens", "suspicious_service_accounts", "mfa_auth_policies",
                 "privileged_access_changes"],
    "endpoint": ["affected_endpoints_review", "malware_persistence", "suspicious_processes_scheduled_tasks",
                 "isolation_removal_safe", "endpoint_protection_health", "remaining_iocs"],
    "cloud_container": ["cloud_audit_events", "affected_workloads_containers", "k8s_rbac_service_accounts",
                        "admission_policies", "image_integrity_provenance", "unauthorized_workloads",
                        "persistence_mechanisms", "cluster_security_posture"],
    "network": ["network_flows", "dns_activity", "suspicious_outbound", "firewall_routing_changes",
                "remaining_malicious_indicators", "segmentation_validated"],
    "data_protection": ["data_access_exfiltration", "storage_permissions", "data_access_controls",
                        "affected_data_classifications", "encryption_key_management",
                        "exposure_determination_documented"],
    "application_cicd": ["deployment_history", "pipeline_execution", "source_control_audit", "secrets_exposure",
                         "dependency_artifact_integrity", "production_build_provenance",
                         "unauthorized_code_config_changes"],
}

REMEDIATION_CATEGORY = {
    "infrastructure": "infrastructure_remediation", "identity": "identity_remediation",
    "endpoint": "endpoint_remediation", "cloud_container": "cloud_security_improvement",
    "network": "network_remediation", "data_protection": "security_remediation",
    "application_cicd": "application_security_improvement",
}

TACTICS = ["initial_access", "execution", "persistence", "privilege_escalation", "defense_evasion",
           "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
           "exfiltration", "impact"]
