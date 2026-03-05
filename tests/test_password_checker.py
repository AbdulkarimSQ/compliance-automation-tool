"""
Tests for Password Checker
"""

import pytest
from src.password_checker import PasswordChecker, PasswordPolicy, CheckResult


class TestPasswordPolicy:
    """Tests for PasswordPolicy dataclass."""

    def test_create_default_policy(self):
        """Test creating policy with defaults."""
        policy = PasswordPolicy()
        assert policy.min_length == 8
        assert policy.require_uppercase is False

    def test_create_custom_policy(self, compliant_password_policy):
        """Test creating custom policy."""
        assert compliant_password_policy.min_length == 14
        assert compliant_password_policy.require_special is True

    def test_to_dict(self, compliant_password_policy):
        """Test converting policy to dict."""
        data = compliant_password_policy.to_dict()
        assert isinstance(data, dict)
        assert data['min_length'] == 14
        assert data['require_uppercase'] is True

    def test_from_dict(self):
        """Test creating policy from dict."""
        data = {
            'min_length': 12,
            'require_uppercase': True,
            'max_age_days': 60
        }
        policy = PasswordPolicy.from_dict(data)
        assert policy.min_length == 12
        assert policy.require_uppercase is True
        assert policy.max_age_days == 60


class TestPasswordCheckerMinLength:
    """Tests for minimum length checking."""

    def test_compliant_length(self, password_checker, compliant_password_policy):
        """Test compliant minimum length."""
        result = password_checker.check_min_length(compliant_password_policy)
        assert result.status == 'COMPLIANT'
        assert result.check_id == 'PWD-001'

    def test_non_compliant_length(self, password_checker, weak_password_policy):
        """Test non-compliant minimum length."""
        result = password_checker.check_min_length(weak_password_policy)
        assert result.status == 'NON_COMPLIANT'
        assert result.severity in ['HIGH', 'MEDIUM']


class TestPasswordCheckerComplexity:
    """Tests for complexity requirements."""

    def test_uppercase_compliant(self, password_checker, compliant_password_policy):
        """Test compliant uppercase requirement."""
        result = password_checker.check_complexity_uppercase(compliant_password_policy)
        assert result.status == 'COMPLIANT'

    def test_uppercase_non_compliant(self, password_checker, weak_password_policy):
        """Test non-compliant uppercase requirement."""
        result = password_checker.check_complexity_uppercase(weak_password_policy)
        assert result.status == 'NON_COMPLIANT'

    def test_special_chars_compliant(self, password_checker, compliant_password_policy):
        """Test compliant special character requirement."""
        result = password_checker.check_complexity_special(compliant_password_policy)
        assert result.status == 'COMPLIANT'


class TestPasswordCheckerExpiration:
    """Tests for password expiration settings."""

    def test_max_age_compliant(self, password_checker, compliant_password_policy):
        """Test compliant max age."""
        result = password_checker.check_max_age(compliant_password_policy)
        assert result.status == 'COMPLIANT'

    def test_max_age_not_set(self, password_checker, weak_password_policy):
        """Test max age not configured."""
        result = password_checker.check_max_age(weak_password_policy)
        assert result.status == 'NON_COMPLIANT'
        assert result.severity == 'HIGH'


class TestPasswordCheckerLockout:
    """Tests for account lockout settings."""

    def test_lockout_threshold_compliant(self, password_checker, compliant_password_policy):
        """Test compliant lockout threshold."""
        result = password_checker.check_lockout_threshold(compliant_password_policy)
        assert result.status == 'COMPLIANT'

    def test_lockout_not_configured(self, password_checker, weak_password_policy):
        """Test lockout not configured."""
        result = password_checker.check_lockout_threshold(weak_password_policy)
        assert result.status == 'NON_COMPLIANT'
        assert result.severity == 'HIGH'

    def test_lockout_duration_compliant(self, password_checker, compliant_password_policy):
        """Test compliant lockout duration."""
        result = password_checker.check_lockout_duration(compliant_password_policy)
        assert result.status == 'COMPLIANT'


class TestPasswordCheckerFullPolicy:
    """Tests for full policy check."""

    def test_check_policy_returns_list(self, password_checker, compliant_password_policy):
        """Test check_policy returns list of results."""
        results = password_checker.check_policy(compliant_password_policy)
        assert isinstance(results, list)
        assert len(results) == 9  # 9 checks
        assert all(isinstance(r, CheckResult) for r in results)

    def test_compliant_policy_score(self, password_checker, compliant_password_policy):
        """Test score for compliant policy."""
        results = password_checker.check_policy(compliant_password_policy)
        score = password_checker.get_compliance_score(results)
        assert score >= 90

    def test_weak_policy_score(self, password_checker, weak_password_policy):
        """Test score for weak policy."""
        results = password_checker.check_policy(weak_password_policy)
        score = password_checker.get_compliance_score(results)
        assert score < 50


class TestPasswordValidation:
    """Tests for password validation."""

    def test_valid_strong_password(self, password_checker):
        """Test validating a strong password."""
        result = password_checker.validate_password("MyStr0ng!P@ssword123")
        assert result['valid'] is True
        assert result['strength'] == 'STRONG'
        assert len(result['issues']) == 0

    def test_invalid_short_password(self, password_checker):
        """Test validating a short password."""
        result = password_checker.validate_password("Short1!")
        assert result['valid'] is False
        assert any('12 characters' in issue for issue in result['issues'])

    def test_invalid_no_uppercase(self, password_checker):
        """Test validating password without uppercase."""
        result = password_checker.validate_password("lowercase123!@#")
        assert result['valid'] is False
        assert any('uppercase' in issue for issue in result['issues'])

    def test_password_strength_weak(self, password_checker):
        """Test weak password strength."""
        result = password_checker.validate_password("password")
        assert result['strength'] == 'WEAK'

    def test_password_strength_medium(self, password_checker):
        """Test medium password strength."""
        result = password_checker.validate_password("Password123")
        assert result['strength'] == 'MEDIUM'
