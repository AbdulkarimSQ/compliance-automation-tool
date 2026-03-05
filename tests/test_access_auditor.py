"""
Tests for Access Auditor
"""

import pytest
from src.access_auditor import AccessAuditor, AccessControlConfig, UserAccount


class TestAccessControlConfig:
    """Tests for AccessControlConfig dataclass."""

    def test_create_default_config(self):
        """Test creating config with defaults."""
        config = AccessControlConfig()
        assert config.mfa_enabled is False
        assert config.session_timeout_minutes == 30

    def test_to_dict(self, compliant_access_config):
        """Test converting config to dict."""
        data = compliant_access_config.to_dict()
        assert isinstance(data, dict)
        assert data['mfa_enabled'] is True

    def test_from_dict(self):
        """Test creating config from dict."""
        data = {
            'mfa_enabled': True,
            'session_timeout_minutes': 10
        }
        config = AccessControlConfig.from_dict(data)
        assert config.mfa_enabled is True
        assert config.session_timeout_minutes == 10


class TestUserAccount:
    """Tests for UserAccount dataclass."""

    def test_create_user(self, admin_user_with_mfa):
        """Test creating user account."""
        assert admin_user_with_mfa.username == "admin"
        assert admin_user_with_mfa.mfa_enabled is True

    def test_user_to_dict(self, admin_user_with_mfa):
        """Test converting user to dict."""
        data = admin_user_with_mfa.to_dict()
        assert data['username'] == "admin"
        assert data['privilege_level'] == "admin"


class TestAccessAuditorConfigChecks:
    """Tests for access control configuration checks."""

    def test_mfa_enabled_compliant(self, access_auditor, compliant_access_config):
        """Test MFA enabled check - compliant."""
        result = access_auditor.check_mfa_enabled(compliant_access_config)
        assert result.status == 'COMPLIANT'

    def test_mfa_disabled_non_compliant(self, access_auditor, weak_access_config):
        """Test MFA disabled - non-compliant."""
        result = access_auditor.check_mfa_enabled(weak_access_config)
        assert result.status == 'NON_COMPLIANT'
        assert result.severity == 'CRITICAL'

    def test_session_timeout_compliant(self, access_auditor, compliant_access_config):
        """Test session timeout - compliant."""
        result = access_auditor.check_session_timeout(compliant_access_config)
        assert result.status == 'COMPLIANT'

    def test_session_timeout_too_long(self, access_auditor, weak_access_config):
        """Test session timeout too long."""
        result = access_auditor.check_session_timeout(weak_access_config)
        assert result.status in ['PARTIAL', 'NON_COMPLIANT']

    def test_failed_login_limit(self, access_auditor, compliant_access_config):
        """Test failed login limit - compliant."""
        result = access_auditor.check_failed_login_limit(compliant_access_config)
        assert result.status == 'COMPLIANT'


class TestAccessAuditorUserAudits:
    """Tests for user account audits."""

    def test_audit_user_mfa_enabled(self, access_auditor, admin_user_with_mfa):
        """Test auditing user with MFA enabled."""
        result = access_auditor.audit_user_mfa(admin_user_with_mfa)
        assert result.status == 'COMPLIANT'

    def test_audit_admin_without_mfa(self, access_auditor, admin_user_without_mfa):
        """Test auditing admin without MFA - critical."""
        result = access_auditor.audit_user_mfa(admin_user_without_mfa)
        assert result.status == 'NON_COMPLIANT'
        assert result.severity == 'CRITICAL'

    def test_audit_inactive_user(self, access_auditor, inactive_user):
        """Test auditing inactive user."""
        result = access_auditor.audit_user_inactive(inactive_user)
        assert result.status == 'NON_COMPLIANT'

    def test_audit_privileged_user_compliant(self, access_auditor, admin_user_with_mfa):
        """Test auditing privileged user - compliant."""
        result = access_auditor.audit_privileged_user(admin_user_with_mfa)
        assert result.status == 'COMPLIANT'

    def test_audit_privileged_user_no_mfa(self, access_auditor, admin_user_without_mfa):
        """Test auditing privileged user without MFA."""
        result = access_auditor.audit_privileged_user(admin_user_without_mfa)
        assert result.status == 'NON_COMPLIANT'
        assert result.severity == 'CRITICAL'


class TestAccessAuditorMultipleUsers:
    """Tests for auditing multiple users."""

    def test_audit_users_returns_dict(self, access_auditor, admin_user_with_mfa, inactive_user):
        """Test audit_users returns proper structure."""
        users = [admin_user_with_mfa, inactive_user]
        result = access_auditor.audit_users(users)

        assert 'total_users' in result
        assert result['total_users'] == 2
        assert 'compliance_percentage' in result
        assert 'user_results' in result

    def test_audit_users_counts(self, access_auditor, admin_user_with_mfa, admin_user_without_mfa):
        """Test user audit counts."""
        users = [admin_user_with_mfa, admin_user_without_mfa]
        result = access_auditor.audit_users(users)

        assert result['users_without_mfa'] == 1
        assert result['privileged_users'] == 2


class TestAccessAuditorComplianceScore:
    """Tests for compliance score calculation."""

    def test_compliance_score_all_compliant(self, access_auditor, compliant_access_config):
        """Test score when all checks pass."""
        results = access_auditor.check_config(compliant_access_config)
        score = access_auditor.get_compliance_score(results)
        assert score == 100.0

    def test_compliance_score_empty(self, access_auditor):
        """Test score with empty results."""
        score = access_auditor.get_compliance_score([])
        assert score == 0.0
