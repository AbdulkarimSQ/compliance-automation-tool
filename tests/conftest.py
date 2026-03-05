"""
Pytest Configuration and Fixtures
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.password_checker import PasswordChecker, PasswordPolicy
from src.access_auditor import AccessAuditor, AccessControlConfig, UserAccount
from src.config_reviewer import ConfigReviewer, SystemConfig


@pytest.fixture
def password_checker():
    """Create a PasswordChecker instance."""
    return PasswordChecker()


@pytest.fixture
def compliant_password_policy():
    """Create a compliant password policy."""
    return PasswordPolicy(
        min_length=14,
        max_length=128,
        require_uppercase=True,
        require_lowercase=True,
        require_numbers=True,
        require_special=True,
        max_age_days=90,
        min_age_days=1,
        history_count=12,
        lockout_threshold=5,
        lockout_duration_minutes=30
    )


@pytest.fixture
def weak_password_policy():
    """Create a weak/non-compliant password policy."""
    return PasswordPolicy(
        min_length=6,
        max_length=20,
        require_uppercase=False,
        require_lowercase=False,
        require_numbers=False,
        require_special=False,
        max_age_days=None,
        min_age_days=0,
        history_count=0,
        lockout_threshold=None,
        lockout_duration_minutes=None
    )


@pytest.fixture
def access_auditor():
    """Create an AccessAuditor instance."""
    return AccessAuditor()


@pytest.fixture
def compliant_access_config():
    """Create a compliant access control configuration."""
    return AccessControlConfig(
        mfa_enabled=True,
        mfa_required_for_admins=True,
        session_timeout_minutes=15,
        max_failed_logins=5,
        concurrent_sessions_allowed=False
    )


@pytest.fixture
def weak_access_config():
    """Create a weak access control configuration."""
    return AccessControlConfig(
        mfa_enabled=False,
        mfa_required_for_admins=False,
        session_timeout_minutes=60,
        max_failed_logins=20,
        concurrent_sessions_allowed=True
    )


@pytest.fixture
def admin_user_with_mfa():
    """Create an admin user with MFA enabled."""
    return UserAccount(
        user_id="USR001",
        username="admin",
        email="admin@test.com",
        status="active",
        privilege_level="admin",
        mfa_enabled=True,
        last_login="2025-02-01"
    )


@pytest.fixture
def admin_user_without_mfa():
    """Create an admin user without MFA."""
    return UserAccount(
        user_id="USR002",
        username="admin2",
        email="admin2@test.com",
        status="active",
        privilege_level="admin",
        mfa_enabled=False,
        last_login="2025-01-15"
    )


@pytest.fixture
def inactive_user():
    """Create an inactive user."""
    return UserAccount(
        user_id="USR003",
        username="inactive",
        email="inactive@test.com",
        status="active",
        privilege_level="standard",
        mfa_enabled=False,
        last_login="2024-06-01"
    )


@pytest.fixture
def config_reviewer():
    """Create a ConfigReviewer instance."""
    return ConfigReviewer()


@pytest.fixture
def secure_system_config():
    """Create a secure system configuration."""
    return SystemConfig(
        system_id="SRV001",
        system_name="Secure Server",
        system_type="server",
        os_type="Linux",
        os_version="Ubuntu 22.04",
        encryption_at_rest=True,
        encryption_in_transit=True,
        tls_version="1.3",
        logging_enabled=True,
        log_retention_days=365,
        antivirus_installed=True,
        antivirus_updated=True,
        firewall_enabled=True,
        backup_enabled=True,
        backup_frequency_days=1,
        pending_updates=0
    )


@pytest.fixture
def insecure_system_config():
    """Create an insecure system configuration."""
    return SystemConfig(
        system_id="SRV002",
        system_name="Insecure Server",
        system_type="server",
        os_type="Linux",
        os_version="CentOS 6",
        encryption_at_rest=False,
        encryption_in_transit=False,
        tls_version="1.0",
        logging_enabled=False,
        log_retention_days=0,
        antivirus_installed=False,
        antivirus_updated=False,
        firewall_enabled=False,
        backup_enabled=False,
        backup_frequency_days=0,
        pending_updates=25,
        unnecessary_services=["telnet", "ftp", "rsh"]
    )
