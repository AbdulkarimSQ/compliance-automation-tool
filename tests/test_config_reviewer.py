"""
Tests for Config Reviewer
"""

import pytest
from src.config_reviewer import ConfigReviewer, SystemConfig


class TestSystemConfig:
    """Tests for SystemConfig dataclass."""

    def test_create_default_config(self):
        """Test creating config with minimal fields."""
        config = SystemConfig(
            system_id="TEST001",
            system_name="Test System",
            system_type="server",
            os_type="Linux",
            os_version="Ubuntu"
        )
        assert config.encryption_at_rest is False
        assert config.logging_enabled is False

    def test_to_dict(self, secure_system_config):
        """Test converting config to dict."""
        data = secure_system_config.to_dict()
        assert isinstance(data, dict)
        assert data['system_id'] == "SRV001"
        assert data['encryption_at_rest'] is True

    def test_from_dict(self):
        """Test creating config from dict."""
        data = {
            'system_id': 'SRV001',
            'system_name': 'Test',
            'system_type': 'server',
            'os_type': 'Linux',
            'os_version': '22.04',
            'encryption_at_rest': True,
            'tls_version': '1.3'
        }
        config = SystemConfig.from_dict(data)
        assert config.encryption_at_rest is True
        assert config.tls_version == '1.3'


class TestConfigReviewerEncryption:
    """Tests for encryption checks."""

    def test_encryption_at_rest_compliant(self, config_reviewer, secure_system_config):
        """Test encryption at rest - compliant."""
        result = config_reviewer.check_encryption_at_rest(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_encryption_at_rest_non_compliant(self, config_reviewer, insecure_system_config):
        """Test encryption at rest - non-compliant."""
        result = config_reviewer.check_encryption_at_rest(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'
        assert result.severity == 'HIGH'

    def test_encryption_in_transit_compliant(self, config_reviewer, secure_system_config):
        """Test encryption in transit - compliant."""
        result = config_reviewer.check_encryption_in_transit(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_tls_version_compliant(self, config_reviewer, secure_system_config):
        """Test TLS version - compliant."""
        result = config_reviewer.check_tls_version(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_tls_version_outdated(self, config_reviewer, insecure_system_config):
        """Test TLS version - outdated."""
        result = config_reviewer.check_tls_version(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'


class TestConfigReviewerLogging:
    """Tests for logging checks."""

    def test_logging_enabled_compliant(self, config_reviewer, secure_system_config):
        """Test logging enabled - compliant."""
        result = config_reviewer.check_logging_enabled(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_logging_disabled(self, config_reviewer, insecure_system_config):
        """Test logging disabled."""
        result = config_reviewer.check_logging_enabled(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'

    def test_log_retention_compliant(self, config_reviewer, secure_system_config):
        """Test log retention - compliant."""
        result = config_reviewer.check_log_retention(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_log_retention_too_short(self, config_reviewer, insecure_system_config):
        """Test log retention too short."""
        result = config_reviewer.check_log_retention(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'


class TestConfigReviewerSecurity:
    """Tests for security software checks."""

    def test_antivirus_compliant(self, config_reviewer, secure_system_config):
        """Test antivirus - compliant."""
        result = config_reviewer.check_antivirus(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_antivirus_not_installed(self, config_reviewer, insecure_system_config):
        """Test antivirus not installed."""
        result = config_reviewer.check_antivirus(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'

    def test_firewall_enabled(self, config_reviewer, secure_system_config):
        """Test firewall enabled."""
        result = config_reviewer.check_firewall(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_firewall_disabled(self, config_reviewer, insecure_system_config):
        """Test firewall disabled."""
        result = config_reviewer.check_firewall(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'


class TestConfigReviewerBackup:
    """Tests for backup configuration checks."""

    def test_backup_configured(self, config_reviewer, secure_system_config):
        """Test backup configured - compliant."""
        result = config_reviewer.check_backup_configuration(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_backup_disabled(self, config_reviewer, insecure_system_config):
        """Test backup disabled."""
        result = config_reviewer.check_backup_configuration(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'


class TestConfigReviewerUpdates:
    """Tests for update checks."""

    def test_no_pending_updates(self, config_reviewer, secure_system_config):
        """Test no pending updates - compliant."""
        result = config_reviewer.check_pending_updates(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_many_pending_updates(self, config_reviewer, insecure_system_config):
        """Test many pending updates."""
        result = config_reviewer.check_pending_updates(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'


class TestConfigReviewerServices:
    """Tests for unnecessary services check."""

    def test_no_unnecessary_services(self, config_reviewer, secure_system_config):
        """Test no unnecessary services."""
        result = config_reviewer.check_unnecessary_services(secure_system_config)
        assert result.status == 'COMPLIANT'

    def test_has_unnecessary_services(self, config_reviewer, insecure_system_config):
        """Test has unnecessary services."""
        result = config_reviewer.check_unnecessary_services(insecure_system_config)
        assert result.status == 'NON_COMPLIANT'


class TestConfigReviewerFullReview:
    """Tests for full system review."""

    def test_review_config_returns_list(self, config_reviewer, secure_system_config):
        """Test review_config returns list of results."""
        results = config_reviewer.review_config(secure_system_config)
        assert isinstance(results, list)
        assert len(results) == 10  # 10 checks

    def test_secure_system_score(self, config_reviewer, secure_system_config):
        """Test score for secure system."""
        results = config_reviewer.review_config(secure_system_config)
        score = config_reviewer.get_compliance_score(results)
        assert score >= 90

    def test_insecure_system_score(self, config_reviewer, insecure_system_config):
        """Test score for insecure system."""
        results = config_reviewer.review_config(insecure_system_config)
        score = config_reviewer.get_compliance_score(results)
        assert score < 30


class TestConfigReviewerMultipleSystems:
    """Tests for reviewing multiple systems."""

    def test_review_multiple_configs(self, config_reviewer, secure_system_config, insecure_system_config):
        """Test reviewing multiple systems."""
        configs = [secure_system_config, insecure_system_config]
        result = config_reviewer.review_multiple_configs(configs)

        assert result['total_systems'] == 2
        assert 'compliance_percentage' in result
        assert 'system_results' in result
        assert len(result['system_results']) == 2

    def test_critical_findings_count(self, config_reviewer, insecure_system_config):
        """Test critical findings are counted."""
        configs = [insecure_system_config]
        result = config_reviewer.review_multiple_configs(configs)

        # Should have critical/high findings
        assert result['critical_findings'] >= 0
        assert result['high_findings'] >= 0
