"""
Access Control Auditor
======================
Audits access control configurations against compliance requirements.
"""

from typing import Dict, List, Optional
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import config
from src.password_checker import CheckResult


class AccountStatus(Enum):
    """User account status."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    LOCKED = "locked"
    DISABLED = "disabled"


class PrivilegeLevel(Enum):
    """User privilege levels."""
    STANDARD = "standard"
    ELEVATED = "elevated"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"


@dataclass
class UserAccount:
    """Represents a user account for auditing."""

    user_id: str
    username: str
    email: str
    status: str
    privilege_level: str
    mfa_enabled: bool = False
    last_login: Optional[str] = None
    created_date: Optional[str] = None
    last_password_change: Optional[str] = None
    failed_login_count: int = 0
    groups: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> 'UserAccount':
        """Create UserAccount from dictionary."""
        return cls(
            user_id=data['user_id'],
            username=data['username'],
            email=data.get('email', ''),
            status=data.get('status', 'active'),
            privilege_level=data.get('privilege_level', 'standard'),
            mfa_enabled=data.get('mfa_enabled', False),
            last_login=data.get('last_login'),
            created_date=data.get('created_date'),
            last_password_change=data.get('last_password_change'),
            failed_login_count=data.get('failed_login_count', 0),
            groups=data.get('groups', []),
            permissions=data.get('permissions', [])
        )

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            'user_id': self.user_id,
            'username': self.username,
            'email': self.email,
            'status': self.status,
            'privilege_level': self.privilege_level,
            'mfa_enabled': self.mfa_enabled,
            'last_login': self.last_login,
            'created_date': self.created_date,
            'last_password_change': self.last_password_change,
            'failed_login_count': self.failed_login_count,
            'groups': self.groups,
            'permissions': self.permissions
        }


@dataclass
class AccessControlConfig:
    """Represents access control system configuration."""

    mfa_enabled: bool = False
    mfa_required_for_admins: bool = False
    session_timeout_minutes: int = 30
    max_failed_logins: int = 10
    concurrent_sessions_allowed: bool = True
    max_concurrent_sessions: int = 5
    ip_restriction_enabled: bool = False
    geo_restriction_enabled: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> 'AccessControlConfig':
        """Create AccessControlConfig from dictionary."""
        return cls(
            mfa_enabled=data.get('mfa_enabled', False),
            mfa_required_for_admins=data.get('mfa_required_for_admins', False),
            session_timeout_minutes=data.get('session_timeout_minutes', 30),
            max_failed_logins=data.get('max_failed_logins', 10),
            concurrent_sessions_allowed=data.get('concurrent_sessions_allowed', True),
            max_concurrent_sessions=data.get('max_concurrent_sessions', 5),
            ip_restriction_enabled=data.get('ip_restriction_enabled', False),
            geo_restriction_enabled=data.get('geo_restriction_enabled', False)
        )

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            'mfa_enabled': self.mfa_enabled,
            'mfa_required_for_admins': self.mfa_required_for_admins,
            'session_timeout_minutes': self.session_timeout_minutes,
            'max_failed_logins': self.max_failed_logins,
            'concurrent_sessions_allowed': self.concurrent_sessions_allowed,
            'max_concurrent_sessions': self.max_concurrent_sessions,
            'ip_restriction_enabled': self.ip_restriction_enabled,
            'geo_restriction_enabled': self.geo_restriction_enabled
        }


class AccessAuditor:
    """Audit access controls against compliance requirements."""

    def __init__(self, requirements: Optional[Dict] = None):
        """
        Initialize the access auditor.

        Args:
            requirements: Custom requirements dict, defaults to config values
        """
        self.requirements = requirements or config.ACCESS_CONTROL_REQUIREMENTS

    def check_mfa_enabled(self, ac_config: AccessControlConfig) -> CheckResult:
        """Check if MFA is enabled system-wide."""
        required = self.requirements['mfa_required']
        current = ac_config.mfa_enabled

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'CRITICAL'

        return CheckResult(
            check_id='ACC-001',
            check_name='Multi-Factor Authentication',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='MFA should be enabled for all users',
            remediation='Enable multi-factor authentication system-wide',
            evidence=f'MFA enabled: {current}'
        )

    def check_session_timeout(self, ac_config: AccessControlConfig) -> CheckResult:
        """Check session timeout configuration."""
        required = self.requirements['session_timeout_minutes']
        current = ac_config.session_timeout_minutes

        if current <= required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif current <= required * 2:
            status = 'PARTIAL'
            severity = 'MEDIUM'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='ACC-002',
            check_name='Session Timeout',
            status=status,
            severity=severity,
            current_value=f'{current} minutes',
            expected_value=f'<= {required} minutes',
            description='Sessions should timeout after period of inactivity',
            remediation=f'Set session timeout to {required} minutes or less',
            evidence=f'Current timeout: {current} minutes'
        )

    def check_failed_login_limit(self, ac_config: AccessControlConfig) -> CheckResult:
        """Check maximum failed login attempts."""
        required = self.requirements['max_failed_logins']
        current = ac_config.max_failed_logins

        if current <= required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif current <= required + 3:
            status = 'PARTIAL'
            severity = 'LOW'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'

        return CheckResult(
            check_id='ACC-003',
            check_name='Failed Login Limit',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=f'<= {required}',
            description='System should limit failed login attempts',
            remediation=f'Set maximum failed logins to {required} or fewer',
            evidence=f'Current limit: {current} attempts'
        )

    def check_config(self, ac_config: AccessControlConfig) -> List[CheckResult]:
        """
        Run all access control configuration checks.

        Args:
            ac_config: The access control configuration to check

        Returns:
            List of check results
        """
        return [
            self.check_mfa_enabled(ac_config),
            self.check_session_timeout(ac_config),
            self.check_failed_login_limit(ac_config)
        ]

    def audit_user_mfa(self, user: UserAccount) -> CheckResult:
        """Check if user has MFA enabled."""
        is_privileged = user.privilege_level in ['admin', 'super_admin', 'elevated']

        if user.mfa_enabled:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif is_privileged:
            status = 'NON_COMPLIANT'
            severity = 'CRITICAL'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='USR-001',
            check_name=f'MFA Status - {user.username}',
            status=status,
            severity=severity,
            current_value=str(user.mfa_enabled),
            expected_value='True',
            description=f'User {user.username} should have MFA enabled',
            remediation=f'Enable MFA for user {user.username}',
            evidence=f'User: {user.username}, MFA: {user.mfa_enabled}, Privilege: {user.privilege_level}'
        )

    def audit_user_inactive(self, user: UserAccount, threshold_days: Optional[int] = None) -> CheckResult:
        """Check if user account is inactive."""
        threshold = threshold_days or self.requirements['inactive_account_days']

        if user.last_login is None:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'
            days_inactive = 'Never logged in'
        else:
            try:
                last_login = datetime.strptime(user.last_login, '%Y-%m-%d')
                days_since = (datetime.now() - last_login).days

                if days_since <= threshold:
                    status = 'COMPLIANT'
                    severity = 'INFO'
                elif days_since <= threshold * 1.5:
                    status = 'PARTIAL'
                    severity = 'LOW'
                else:
                    status = 'NON_COMPLIANT'
                    severity = 'MEDIUM'

                days_inactive = f'{days_since} days'
            except ValueError:
                status = 'NON_COMPLIANT'
                severity = 'LOW'
                days_inactive = 'Invalid date format'

        return CheckResult(
            check_id='USR-002',
            check_name=f'Account Activity - {user.username}',
            status=status,
            severity=severity,
            current_value=days_inactive,
            expected_value=f'<= {threshold} days',
            description=f'User {user.username} account activity check',
            remediation=f'Review and disable inactive account: {user.username}',
            evidence=f'User: {user.username}, Last login: {user.last_login}'
        )

    def audit_privileged_user(self, user: UserAccount) -> CheckResult:
        """Audit privileged user accounts."""
        is_privileged = user.privilege_level in ['admin', 'super_admin']

        if not is_privileged:
            return CheckResult(
                check_id='USR-003',
                check_name=f'Privileged Access - {user.username}',
                status='NOT_APPLICABLE',
                severity='INFO',
                current_value=user.privilege_level,
                expected_value='N/A',
                description='User is not a privileged account',
                remediation='N/A',
                evidence=f'User: {user.username}, Level: {user.privilege_level}'
            )

        issues = []

        if not user.mfa_enabled:
            issues.append('MFA not enabled')

        if user.status != 'active':
            issues.append(f'Account status: {user.status}')

        if issues:
            status = 'NON_COMPLIANT'
            severity = 'CRITICAL'
        else:
            status = 'COMPLIANT'
            severity = 'INFO'

        return CheckResult(
            check_id='USR-003',
            check_name=f'Privileged Access - {user.username}',
            status=status,
            severity=severity,
            current_value=', '.join(issues) if issues else 'No issues',
            expected_value='MFA enabled, Active status',
            description=f'Privileged account {user.username} security check',
            remediation=f'Address issues for privileged user: {", ".join(issues)}' if issues else 'N/A',
            evidence=f'User: {user.username}, Level: {user.privilege_level}, MFA: {user.mfa_enabled}'
        )

    def audit_user(self, user: UserAccount) -> List[CheckResult]:
        """
        Run all user account audits.

        Args:
            user: The user account to audit

        Returns:
            List of check results
        """
        return [
            self.audit_user_mfa(user),
            self.audit_user_inactive(user),
            self.audit_privileged_user(user)
        ]

    def audit_users(self, users: List[UserAccount]) -> Dict:
        """
        Audit multiple user accounts.

        Args:
            users: List of user accounts to audit

        Returns:
            Dictionary with audit summary and individual results
        """
        all_results = []
        user_results = {}

        for user in users:
            results = self.audit_user(user)
            user_results[user.username] = results
            all_results.extend(results)

        # Calculate statistics
        total_checks = len(all_results)
        compliant = sum(1 for r in all_results if r.status == 'COMPLIANT')
        non_compliant = sum(1 for r in all_results if r.status == 'NON_COMPLIANT')
        partial = sum(1 for r in all_results if r.status == 'PARTIAL')

        # Count users without MFA
        users_without_mfa = sum(1 for u in users if not u.mfa_enabled)

        # Count privileged users
        privileged_users = sum(1 for u in users if u.privilege_level in ['admin', 'super_admin'])

        return {
            'total_users': len(users),
            'total_checks': total_checks,
            'compliant_checks': compliant,
            'non_compliant_checks': non_compliant,
            'partial_checks': partial,
            'compliance_percentage': round(compliant / total_checks * 100, 1) if total_checks > 0 else 0,
            'users_without_mfa': users_without_mfa,
            'privileged_users': privileged_users,
            'user_results': user_results,
            'all_results': all_results
        }

    def get_compliance_score(self, results: List[CheckResult]) -> float:
        """
        Calculate compliance score from check results.

        Args:
            results: List of check results

        Returns:
            Compliance score (0-100)
        """
        if not results:
            return 0.0

        score_map = {
            'COMPLIANT': 100,
            'PARTIAL': 50,
            'NON_COMPLIANT': 0,
            'NOT_APPLICABLE': None
        }

        scores = []
        for result in results:
            score = score_map.get(result.status)
            if score is not None:
                scores.append(score)

        if not scores:
            return 0.0

        return round(sum(scores) / len(scores), 1)
