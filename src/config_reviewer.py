"""
System Configuration Reviewer
=============================
Reviews system configurations against security compliance requirements.
"""

from typing import Dict, List, Optional
from dataclasses import dataclass, field
from datetime import datetime

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import config
from src.password_checker import CheckResult


@dataclass
class SystemConfig:
    """Represents a system configuration for compliance review."""

    system_id: str
    system_name: str
    system_type: str  # server, workstation, network_device, etc.
    os_type: str
    os_version: str

    # Encryption settings
    encryption_at_rest: bool = False
    encryption_in_transit: bool = False
    tls_version: str = "1.0"

    # Logging settings
    logging_enabled: bool = False
    log_retention_days: int = 0
    audit_logging: bool = False

    # Update settings
    auto_updates_enabled: bool = False
    last_update_date: Optional[str] = None
    pending_updates: int = 0

    # Security software
    antivirus_installed: bool = False
    antivirus_updated: bool = False
    firewall_enabled: bool = False
    edr_installed: bool = False

    # Backup settings
    backup_enabled: bool = False
    backup_frequency_days: int = 0
    last_backup_date: Optional[str] = None
    backup_tested: bool = False

    # Network settings
    open_ports: List[int] = field(default_factory=list)
    unnecessary_services: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> 'SystemConfig':
        """Create SystemConfig from dictionary."""
        return cls(
            system_id=data['system_id'],
            system_name=data['system_name'],
            system_type=data.get('system_type', 'server'),
            os_type=data.get('os_type', 'unknown'),
            os_version=data.get('os_version', 'unknown'),
            encryption_at_rest=data.get('encryption_at_rest', False),
            encryption_in_transit=data.get('encryption_in_transit', False),
            tls_version=data.get('tls_version', '1.0'),
            logging_enabled=data.get('logging_enabled', False),
            log_retention_days=data.get('log_retention_days', 0),
            audit_logging=data.get('audit_logging', False),
            auto_updates_enabled=data.get('auto_updates_enabled', False),
            last_update_date=data.get('last_update_date'),
            pending_updates=data.get('pending_updates', 0),
            antivirus_installed=data.get('antivirus_installed', False),
            antivirus_updated=data.get('antivirus_updated', False),
            firewall_enabled=data.get('firewall_enabled', False),
            edr_installed=data.get('edr_installed', False),
            backup_enabled=data.get('backup_enabled', False),
            backup_frequency_days=data.get('backup_frequency_days', 0),
            last_backup_date=data.get('last_backup_date'),
            backup_tested=data.get('backup_tested', False),
            open_ports=data.get('open_ports', []),
            unnecessary_services=data.get('unnecessary_services', [])
        )

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            'system_id': self.system_id,
            'system_name': self.system_name,
            'system_type': self.system_type,
            'os_type': self.os_type,
            'os_version': self.os_version,
            'encryption_at_rest': self.encryption_at_rest,
            'encryption_in_transit': self.encryption_in_transit,
            'tls_version': self.tls_version,
            'logging_enabled': self.logging_enabled,
            'log_retention_days': self.log_retention_days,
            'audit_logging': self.audit_logging,
            'auto_updates_enabled': self.auto_updates_enabled,
            'last_update_date': self.last_update_date,
            'pending_updates': self.pending_updates,
            'antivirus_installed': self.antivirus_installed,
            'antivirus_updated': self.antivirus_updated,
            'firewall_enabled': self.firewall_enabled,
            'edr_installed': self.edr_installed,
            'backup_enabled': self.backup_enabled,
            'backup_frequency_days': self.backup_frequency_days,
            'last_backup_date': self.last_backup_date,
            'backup_tested': self.backup_tested,
            'open_ports': self.open_ports,
            'unnecessary_services': self.unnecessary_services
        }


class ConfigReviewer:
    """Review system configurations against compliance requirements."""

    def __init__(self, requirements: Optional[Dict] = None):
        """
        Initialize the config reviewer.

        Args:
            requirements: Custom requirements dict, defaults to config values
        """
        self.requirements = requirements or config.SYSTEM_CONFIG_REQUIREMENTS

    def check_encryption_at_rest(self, sys_config: SystemConfig) -> CheckResult:
        """Check encryption at rest configuration."""
        required = self.requirements['encryption_at_rest']
        current = sys_config.encryption_at_rest

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='CFG-001',
            check_name='Encryption at Rest',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='Data should be encrypted at rest',
            remediation='Enable full disk encryption or database encryption',
            evidence=f'System: {sys_config.system_name}, Encryption at rest: {current}'
        )

    def check_encryption_in_transit(self, sys_config: SystemConfig) -> CheckResult:
        """Check encryption in transit configuration."""
        required = self.requirements['encryption_in_transit']
        current = sys_config.encryption_in_transit

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='CFG-002',
            check_name='Encryption in Transit',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='Data should be encrypted in transit',
            remediation='Enable TLS/SSL for all network communications',
            evidence=f'System: {sys_config.system_name}, Encryption in transit: {current}'
        )

    def check_tls_version(self, sys_config: SystemConfig) -> CheckResult:
        """Check TLS version configuration."""
        required = self.requirements['min_tls_version']
        current = sys_config.tls_version

        # Version comparison
        version_order = {'1.0': 1, '1.1': 2, '1.2': 3, '1.3': 4}
        current_order = version_order.get(current, 0)
        required_order = version_order.get(required, 3)

        if current_order >= required_order:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif current_order == required_order - 1:
            status = 'PARTIAL'
            severity = 'MEDIUM'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='CFG-003',
            check_name='TLS Version',
            status=status,
            severity=severity,
            current_value=f'TLS {current}',
            expected_value=f'>= TLS {required}',
            description='System should use secure TLS version',
            remediation=f'Upgrade TLS to version {required} or higher',
            evidence=f'System: {sys_config.system_name}, TLS version: {current}'
        )

    def check_logging_enabled(self, sys_config: SystemConfig) -> CheckResult:
        """Check if logging is enabled."""
        required = self.requirements['logging_enabled']
        current = sys_config.logging_enabled

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='CFG-004',
            check_name='Logging Enabled',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='System logging should be enabled',
            remediation='Enable system logging and audit trails',
            evidence=f'System: {sys_config.system_name}, Logging: {current}'
        )

    def check_log_retention(self, sys_config: SystemConfig) -> CheckResult:
        """Check log retention period."""
        required = self.requirements['log_retention_days']
        current = sys_config.log_retention_days

        if current >= required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif current >= required // 2:
            status = 'PARTIAL'
            severity = 'MEDIUM'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'

        return CheckResult(
            check_id='CFG-005',
            check_name='Log Retention',
            status=status,
            severity=severity,
            current_value=f'{current} days',
            expected_value=f'>= {required} days',
            description='Logs should be retained for compliance period',
            remediation=f'Configure log retention to at least {required} days',
            evidence=f'System: {sys_config.system_name}, Retention: {current} days'
        )

    def check_antivirus(self, sys_config: SystemConfig) -> CheckResult:
        """Check antivirus configuration."""
        required = self.requirements['antivirus_required']

        if not required:
            return CheckResult(
                check_id='CFG-006',
                check_name='Antivirus',
                status='NOT_APPLICABLE',
                severity='INFO',
                current_value='N/A',
                expected_value='N/A',
                description='Antivirus not required for this system type',
                remediation='N/A',
                evidence=f'System: {sys_config.system_name}'
            )

        if sys_config.antivirus_installed and sys_config.antivirus_updated:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif sys_config.antivirus_installed:
            status = 'PARTIAL'
            severity = 'MEDIUM'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        current = f"Installed: {sys_config.antivirus_installed}, Updated: {sys_config.antivirus_updated}"

        return CheckResult(
            check_id='CFG-006',
            check_name='Antivirus',
            status=status,
            severity=severity,
            current_value=current,
            expected_value='Installed and updated',
            description='Antivirus should be installed and up to date',
            remediation='Install and update antivirus software',
            evidence=f'System: {sys_config.system_name}, {current}'
        )

    def check_firewall(self, sys_config: SystemConfig) -> CheckResult:
        """Check firewall configuration."""
        required = self.requirements['firewall_enabled']
        current = sys_config.firewall_enabled

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='CFG-007',
            check_name='Firewall',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='Firewall should be enabled',
            remediation='Enable and configure host-based firewall',
            evidence=f'System: {sys_config.system_name}, Firewall: {current}'
        )

    def check_backup_configuration(self, sys_config: SystemConfig) -> CheckResult:
        """Check backup configuration."""
        required_freq = self.requirements['backup_frequency_days']

        if not sys_config.backup_enabled:
            return CheckResult(
                check_id='CFG-008',
                check_name='Backup Configuration',
                status='NON_COMPLIANT',
                severity='HIGH',
                current_value='Backup disabled',
                expected_value=f'Enabled, frequency <= {required_freq} days',
                description='Regular backups should be configured',
                remediation='Enable and configure regular backups',
                evidence=f'System: {sys_config.system_name}, Backup: disabled'
            )

        if sys_config.backup_frequency_days <= required_freq:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif sys_config.backup_frequency_days <= required_freq * 2:
            status = 'PARTIAL'
            severity = 'MEDIUM'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='CFG-008',
            check_name='Backup Configuration',
            status=status,
            severity=severity,
            current_value=f'Every {sys_config.backup_frequency_days} days',
            expected_value=f'<= {required_freq} days',
            description='Backups should run at required frequency',
            remediation=f'Configure backups to run at least every {required_freq} days',
            evidence=f'System: {sys_config.system_name}, Frequency: {sys_config.backup_frequency_days} days'
        )

    def check_pending_updates(self, sys_config: SystemConfig) -> CheckResult:
        """Check for pending security updates."""
        current = sys_config.pending_updates

        if current == 0:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif current <= 5:
            status = 'PARTIAL'
            severity = 'MEDIUM'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='CFG-009',
            check_name='Pending Updates',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value='0',
            description='All security updates should be applied',
            remediation='Apply all pending security updates',
            evidence=f'System: {sys_config.system_name}, Pending updates: {current}'
        )

    def check_unnecessary_services(self, sys_config: SystemConfig) -> CheckResult:
        """Check for unnecessary services running."""
        services = sys_config.unnecessary_services

        if not services:
            status = 'COMPLIANT'
            severity = 'INFO'
            current = 'None detected'
        elif len(services) <= 2:
            status = 'PARTIAL'
            severity = 'LOW'
            current = ', '.join(services)
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'
            current = ', '.join(services)

        return CheckResult(
            check_id='CFG-010',
            check_name='Unnecessary Services',
            status=status,
            severity=severity,
            current_value=current,
            expected_value='None',
            description='Unnecessary services should be disabled',
            remediation=f'Disable unnecessary services: {current}' if services else 'N/A',
            evidence=f'System: {sys_config.system_name}, Services: {current}'
        )

    def review_config(self, sys_config: SystemConfig) -> List[CheckResult]:
        """
        Run all configuration checks on a system.

        Args:
            sys_config: The system configuration to review

        Returns:
            List of check results
        """
        return [
            self.check_encryption_at_rest(sys_config),
            self.check_encryption_in_transit(sys_config),
            self.check_tls_version(sys_config),
            self.check_logging_enabled(sys_config),
            self.check_log_retention(sys_config),
            self.check_antivirus(sys_config),
            self.check_firewall(sys_config),
            self.check_backup_configuration(sys_config),
            self.check_pending_updates(sys_config),
            self.check_unnecessary_services(sys_config)
        ]

    def review_multiple_configs(self, configs: List[SystemConfig]) -> Dict:
        """
        Review multiple system configurations.

        Args:
            configs: List of system configurations to review

        Returns:
            Dictionary with review summary and individual results
        """
        all_results = []
        system_results = {}

        for sys_config in configs:
            results = self.review_config(sys_config)
            system_results[sys_config.system_id] = {
                'system_name': sys_config.system_name,
                'system_type': sys_config.system_type,
                'results': results,
                'score': self.get_compliance_score(results)
            }
            all_results.extend(results)

        # Calculate overall statistics
        total_checks = len(all_results)
        compliant = sum(1 for r in all_results if r.status == 'COMPLIANT')
        non_compliant = sum(1 for r in all_results if r.status == 'NON_COMPLIANT')
        partial = sum(1 for r in all_results if r.status == 'PARTIAL')

        # Count critical findings
        critical_findings = sum(1 for r in all_results if r.severity == 'CRITICAL' and r.status == 'NON_COMPLIANT')
        high_findings = sum(1 for r in all_results if r.severity == 'HIGH' and r.status == 'NON_COMPLIANT')

        return {
            'total_systems': len(configs),
            'total_checks': total_checks,
            'compliant_checks': compliant,
            'non_compliant_checks': non_compliant,
            'partial_checks': partial,
            'compliance_percentage': round(compliant / total_checks * 100, 1) if total_checks > 0 else 0,
            'critical_findings': critical_findings,
            'high_findings': high_findings,
            'system_results': system_results,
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
