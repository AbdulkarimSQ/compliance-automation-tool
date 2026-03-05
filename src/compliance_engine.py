"""
Compliance Engine
=================
Main compliance assessment engine that orchestrates all checks.
"""

from typing import Dict, List, Optional
from dataclasses import dataclass
from datetime import datetime
import json

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import config
from src.password_checker import PasswordChecker, PasswordPolicy, CheckResult
from src.access_auditor import AccessAuditor, AccessControlConfig, UserAccount
from src.config_reviewer import ConfigReviewer, SystemConfig


@dataclass
class ComplianceReport:
    """Complete compliance assessment report."""

    report_id: str
    report_date: str
    framework: str
    organization: str

    # Scores
    overall_score: float
    password_score: float
    access_control_score: float
    system_config_score: float

    # Counts
    total_checks: int
    passed_checks: int
    failed_checks: int
    partial_checks: int

    # Findings by severity
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int

    # Detailed results
    password_results: List[CheckResult]
    access_results: List[CheckResult]
    config_results: List[CheckResult]

    def to_dict(self) -> dict:
        """Convert report to dictionary."""
        return {
            'report_id': self.report_id,
            'report_date': self.report_date,
            'framework': self.framework,
            'organization': self.organization,
            'scores': {
                'overall': self.overall_score,
                'password_policy': self.password_score,
                'access_control': self.access_control_score,
                'system_configuration': self.system_config_score
            },
            'summary': {
                'total_checks': self.total_checks,
                'passed': self.passed_checks,
                'failed': self.failed_checks,
                'partial': self.partial_checks
            },
            'findings_by_severity': {
                'critical': self.critical_findings,
                'high': self.high_findings,
                'medium': self.medium_findings,
                'low': self.low_findings
            },
            'detailed_results': {
                'password_policy': [self._result_to_dict(r) for r in self.password_results],
                'access_control': [self._result_to_dict(r) for r in self.access_results],
                'system_configuration': [self._result_to_dict(r) for r in self.config_results]
            }
        }

    def _result_to_dict(self, result: CheckResult) -> dict:
        """Convert CheckResult to dictionary."""
        return {
            'check_id': result.check_id,
            'check_name': result.check_name,
            'status': result.status,
            'severity': result.severity,
            'current_value': result.current_value,
            'expected_value': result.expected_value,
            'description': result.description,
            'remediation': result.remediation,
            'evidence': result.evidence
        }


class ComplianceEngine:
    """
    Main compliance assessment engine.

    Orchestrates password, access control, and system configuration checks
    against selected compliance frameworks.
    """

    def __init__(self, framework: str = 'ISO27001'):
        """
        Initialize the compliance engine.

        Args:
            framework: Compliance framework to use (ISO27001, NIST, CIS, NCA_ECC)
        """
        self.framework = framework
        self.framework_info = config.COMPLIANCE_FRAMEWORKS.get(
            framework,
            config.COMPLIANCE_FRAMEWORKS['ISO27001']
        )

        # Initialize checkers
        self.password_checker = PasswordChecker()
        self.access_auditor = AccessAuditor()
        self.config_reviewer = ConfigReviewer()

    def assess_password_policy(self, policy: PasswordPolicy) -> Dict:
        """
        Assess password policy compliance.

        Args:
            policy: Password policy to assess

        Returns:
            Dictionary with results and score
        """
        results = self.password_checker.check_policy(policy)
        score = self.password_checker.get_compliance_score(results)

        return {
            'results': results,
            'score': score,
            'total_checks': len(results),
            'passed': sum(1 for r in results if r.status == 'COMPLIANT'),
            'failed': sum(1 for r in results if r.status == 'NON_COMPLIANT'),
            'partial': sum(1 for r in results if r.status == 'PARTIAL')
        }

    def assess_access_controls(
        self,
        ac_config: AccessControlConfig,
        users: Optional[List[UserAccount]] = None
    ) -> Dict:
        """
        Assess access control compliance.

        Args:
            ac_config: Access control configuration
            users: Optional list of users to audit

        Returns:
            Dictionary with results and score
        """
        # Check configuration
        config_results = self.access_auditor.check_config(ac_config)

        # Audit users if provided
        user_results = []
        if users:
            audit_summary = self.access_auditor.audit_users(users)
            user_results = audit_summary['all_results']

        all_results = config_results + user_results
        score = self.access_auditor.get_compliance_score(all_results)

        return {
            'results': all_results,
            'config_results': config_results,
            'user_results': user_results,
            'score': score,
            'total_checks': len(all_results),
            'passed': sum(1 for r in all_results if r.status == 'COMPLIANT'),
            'failed': sum(1 for r in all_results if r.status == 'NON_COMPLIANT'),
            'partial': sum(1 for r in all_results if r.status == 'PARTIAL')
        }

    def assess_system_configs(self, configs: List[SystemConfig]) -> Dict:
        """
        Assess system configuration compliance.

        Args:
            configs: List of system configurations to assess

        Returns:
            Dictionary with results and score
        """
        review_summary = self.config_reviewer.review_multiple_configs(configs)

        return {
            'results': review_summary['all_results'],
            'system_results': review_summary['system_results'],
            'score': review_summary['compliance_percentage'],
            'total_checks': review_summary['total_checks'],
            'passed': review_summary['compliant_checks'],
            'failed': review_summary['non_compliant_checks'],
            'partial': review_summary['partial_checks'],
            'critical_findings': review_summary['critical_findings'],
            'high_findings': review_summary['high_findings']
        }

    def run_full_assessment(
        self,
        password_policy: PasswordPolicy,
        access_config: AccessControlConfig,
        users: List[UserAccount],
        system_configs: List[SystemConfig],
        organization: str = "Organization"
    ) -> ComplianceReport:
        """
        Run a complete compliance assessment.

        Args:
            password_policy: Password policy to assess
            access_config: Access control configuration
            users: List of users to audit
            system_configs: List of system configurations
            organization: Organization name for the report

        Returns:
            Complete ComplianceReport
        """
        # Run all assessments
        pwd_assessment = self.assess_password_policy(password_policy)
        access_assessment = self.assess_access_controls(access_config, users)
        config_assessment = self.assess_system_configs(system_configs)

        # Combine all results
        all_results = (
            pwd_assessment['results'] +
            access_assessment['results'] +
            config_assessment['results']
        )

        # Calculate overall score (weighted average)
        overall_score = round(
            (pwd_assessment['score'] * 0.25 +
             access_assessment['score'] * 0.35 +
             config_assessment['score'] * 0.40),
            1
        )

        # Count findings by severity
        critical = sum(1 for r in all_results if r.severity == 'CRITICAL' and r.status == 'NON_COMPLIANT')
        high = sum(1 for r in all_results if r.severity == 'HIGH' and r.status == 'NON_COMPLIANT')
        medium = sum(1 for r in all_results if r.severity == 'MEDIUM' and r.status == 'NON_COMPLIANT')
        low = sum(1 for r in all_results if r.severity == 'LOW' and r.status == 'NON_COMPLIANT')

        # Generate report
        report = ComplianceReport(
            report_id=f"CR-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            report_date=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            framework=self.framework_info['name'],
            organization=organization,
            overall_score=overall_score,
            password_score=pwd_assessment['score'],
            access_control_score=access_assessment['score'],
            system_config_score=config_assessment['score'],
            total_checks=len(all_results),
            passed_checks=sum(1 for r in all_results if r.status == 'COMPLIANT'),
            failed_checks=sum(1 for r in all_results if r.status == 'NON_COMPLIANT'),
            partial_checks=sum(1 for r in all_results if r.status == 'PARTIAL'),
            critical_findings=critical,
            high_findings=high,
            medium_findings=medium,
            low_findings=low,
            password_results=pwd_assessment['results'],
            access_results=access_assessment['results'],
            config_results=config_assessment['results']
        )

        return report

    def get_compliance_status(self, score: float) -> str:
        """
        Get compliance status based on score.

        Args:
            score: Compliance score (0-100)

        Returns:
            Status string
        """
        if score >= 90:
            return 'COMPLIANT'
        elif score >= 70:
            return 'PARTIALLY_COMPLIANT'
        elif score >= 50:
            return 'NEEDS_IMPROVEMENT'
        else:
            return 'NON_COMPLIANT'

    def get_remediation_priority(self, results: List[CheckResult]) -> List[CheckResult]:
        """
        Get prioritized list of remediations.

        Args:
            results: List of check results

        Returns:
            List of non-compliant results sorted by priority
        """
        # Filter non-compliant results
        non_compliant = [r for r in results if r.status in ['NON_COMPLIANT', 'PARTIAL']]

        # Sort by severity priority
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        non_compliant.sort(key=lambda x: severity_order.get(x.severity, 5))

        return non_compliant
