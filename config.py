"""
Compliance Automation Tool - Configuration
==========================================
Defines compliance standards, thresholds, and checking parameters.
"""

# Supported Compliance Frameworks
COMPLIANCE_FRAMEWORKS = {
    'ISO27001': {
        'name': 'ISO/IEC 27001:2022',
        'description': 'Information Security Management System',
        'policy_file': 'policies/iso27001.json'
    },
    'NIST': {
        'name': 'NIST Cybersecurity Framework',
        'description': 'Cybersecurity Framework for Critical Infrastructure',
        'policy_file': 'policies/nist.json'
    },
    'CIS': {
        'name': 'CIS Controls v8',
        'description': 'Center for Internet Security Controls',
        'policy_file': 'policies/cis_benchmarks.json'
    },
    'NCA_ECC': {
        'name': 'NCA Essential Cybersecurity Controls',
        'description': 'Saudi National Cybersecurity Authority Controls',
        'policy_file': 'policies/nca_ecc.json'
    }
}

# Password Policy Requirements
PASSWORD_REQUIREMENTS = {
    'min_length': 12,
    'max_length': 128,
    'require_uppercase': True,
    'require_lowercase': True,
    'require_numbers': True,
    'require_special': True,
    'max_age_days': 90,
    'min_age_days': 1,
    'history_count': 12,
    'lockout_threshold': 5,
    'lockout_duration_minutes': 30
}

# Access Control Requirements
ACCESS_CONTROL_REQUIREMENTS = {
    'mfa_required': True,
    'session_timeout_minutes': 15,
    'max_failed_logins': 5,
    'review_frequency_days': 90,
    'privileged_access_review_days': 30,
    'inactive_account_days': 90,
    'separation_of_duties': True
}

# System Configuration Requirements
SYSTEM_CONFIG_REQUIREMENTS = {
    'encryption_at_rest': True,
    'encryption_in_transit': True,
    'min_tls_version': '1.2',
    'logging_enabled': True,
    'log_retention_days': 365,
    'auto_updates_enabled': True,
    'antivirus_required': True,
    'firewall_enabled': True,
    'backup_frequency_days': 1,
    'backup_retention_days': 30
}

# Compliance Status Levels
COMPLIANCE_STATUS = {
    'COMPLIANT': {'color': 'green', 'score': 100},
    'PARTIAL': {'color': 'yellow', 'score': 50},
    'NON_COMPLIANT': {'color': 'red', 'score': 0},
    'NOT_APPLICABLE': {'color': 'gray', 'score': None}
}

# Severity Levels for Findings
FINDING_SEVERITY = {
    'CRITICAL': {'priority': 1, 'remediation_days': 7},
    'HIGH': {'priority': 2, 'remediation_days': 30},
    'MEDIUM': {'priority': 3, 'remediation_days': 90},
    'LOW': {'priority': 4, 'remediation_days': 180},
    'INFO': {'priority': 5, 'remediation_days': None}
}

# Report Settings
REPORT_CONFIG = {
    'company_name': 'Compliance Automation Framework',
    'report_author': 'Abdulkarim Alqahtani',
    'include_remediation': True,
    'include_evidence': True,
    'output_formats': ['JSON', 'CSV', 'HTML']
}
