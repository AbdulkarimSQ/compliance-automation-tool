"""
Password Policy Checker
=======================
Validates password policies against compliance requirements.
"""

import re
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from datetime import datetime

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import config


@dataclass
class PasswordPolicy:
    """Represents a password policy configuration."""

    min_length: int = 8
    max_length: int = 128
    require_uppercase: bool = False
    require_lowercase: bool = False
    require_numbers: bool = False
    require_special: bool = False
    max_age_days: Optional[int] = None
    min_age_days: Optional[int] = None
    history_count: int = 0
    lockout_threshold: Optional[int] = None
    lockout_duration_minutes: Optional[int] = None

    @classmethod
    def from_dict(cls, data: dict) -> 'PasswordPolicy':
        """Create PasswordPolicy from dictionary."""
        return cls(
            min_length=data.get('min_length', 8),
            max_length=data.get('max_length', 128),
            require_uppercase=data.get('require_uppercase', False),
            require_lowercase=data.get('require_lowercase', False),
            require_numbers=data.get('require_numbers', False),
            require_special=data.get('require_special', False),
            max_age_days=data.get('max_age_days'),
            min_age_days=data.get('min_age_days'),
            history_count=data.get('history_count', 0),
            lockout_threshold=data.get('lockout_threshold'),
            lockout_duration_minutes=data.get('lockout_duration_minutes')
        )

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            'min_length': self.min_length,
            'max_length': self.max_length,
            'require_uppercase': self.require_uppercase,
            'require_lowercase': self.require_lowercase,
            'require_numbers': self.require_numbers,
            'require_special': self.require_special,
            'max_age_days': self.max_age_days,
            'min_age_days': self.min_age_days,
            'history_count': self.history_count,
            'lockout_threshold': self.lockout_threshold,
            'lockout_duration_minutes': self.lockout_duration_minutes
        }


@dataclass
class CheckResult:
    """Result of a compliance check."""

    check_id: str
    check_name: str
    status: str  # COMPLIANT, PARTIAL, NON_COMPLIANT, NOT_APPLICABLE
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    current_value: str
    expected_value: str
    description: str
    remediation: str = ""
    evidence: str = ""


class PasswordChecker:
    """Check password policies against compliance requirements."""

    def __init__(self, requirements: Optional[Dict] = None):
        """
        Initialize the password checker.

        Args:
            requirements: Custom requirements dict, defaults to config values
        """
        self.requirements = requirements or config.PASSWORD_REQUIREMENTS

    def check_min_length(self, policy: PasswordPolicy) -> CheckResult:
        """Check minimum password length requirement."""
        required = self.requirements['min_length']
        current = policy.min_length

        if current >= required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif current >= required - 4:
            status = 'PARTIAL'
            severity = 'MEDIUM'
        else:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'

        return CheckResult(
            check_id='PWD-001',
            check_name='Minimum Password Length',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=f'>= {required}',
            description='Password minimum length should meet security requirements',
            remediation=f'Increase minimum password length to at least {required} characters',
            evidence=f'Current policy: {current} characters'
        )

    def check_complexity_uppercase(self, policy: PasswordPolicy) -> CheckResult:
        """Check uppercase requirement."""
        required = self.requirements['require_uppercase']
        current = policy.require_uppercase

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'

        return CheckResult(
            check_id='PWD-002',
            check_name='Uppercase Character Requirement',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='Passwords should require at least one uppercase letter',
            remediation='Enable uppercase character requirement in password policy',
            evidence=f'Uppercase required: {current}'
        )

    def check_complexity_lowercase(self, policy: PasswordPolicy) -> CheckResult:
        """Check lowercase requirement."""
        required = self.requirements['require_lowercase']
        current = policy.require_lowercase

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'

        return CheckResult(
            check_id='PWD-003',
            check_name='Lowercase Character Requirement',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='Passwords should require at least one lowercase letter',
            remediation='Enable lowercase character requirement in password policy',
            evidence=f'Lowercase required: {current}'
        )

    def check_complexity_numbers(self, policy: PasswordPolicy) -> CheckResult:
        """Check numeric character requirement."""
        required = self.requirements['require_numbers']
        current = policy.require_numbers

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'

        return CheckResult(
            check_id='PWD-004',
            check_name='Numeric Character Requirement',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='Passwords should require at least one number',
            remediation='Enable numeric character requirement in password policy',
            evidence=f'Numbers required: {current}'
        )

    def check_complexity_special(self, policy: PasswordPolicy) -> CheckResult:
        """Check special character requirement."""
        required = self.requirements['require_special']
        current = policy.require_special

        if current == required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif not required:
            status = 'COMPLIANT'
            severity = 'INFO'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'

        return CheckResult(
            check_id='PWD-005',
            check_name='Special Character Requirement',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=str(required),
            description='Passwords should require at least one special character',
            remediation='Enable special character requirement in password policy',
            evidence=f'Special characters required: {current}'
        )

    def check_max_age(self, policy: PasswordPolicy) -> CheckResult:
        """Check password maximum age requirement."""
        required = self.requirements['max_age_days']
        current = policy.max_age_days

        if current is None:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'
            current_str = 'Not set (never expires)'
        elif current <= required:
            status = 'COMPLIANT'
            severity = 'INFO'
            current_str = f'{current} days'
        elif current <= required + 30:
            status = 'PARTIAL'
            severity = 'LOW'
            current_str = f'{current} days'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'
            current_str = f'{current} days'

        return CheckResult(
            check_id='PWD-006',
            check_name='Password Maximum Age',
            status=status,
            severity=severity,
            current_value=current_str,
            expected_value=f'<= {required} days',
            description='Passwords should expire within the required timeframe',
            remediation=f'Set password maximum age to {required} days or less',
            evidence=f'Current max age: {current_str}'
        )

    def check_history(self, policy: PasswordPolicy) -> CheckResult:
        """Check password history requirement."""
        required = self.requirements['history_count']
        current = policy.history_count

        if current >= required:
            status = 'COMPLIANT'
            severity = 'INFO'
        elif current >= required // 2:
            status = 'PARTIAL'
            severity = 'LOW'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'

        return CheckResult(
            check_id='PWD-007',
            check_name='Password History',
            status=status,
            severity=severity,
            current_value=str(current),
            expected_value=f'>= {required}',
            description='System should remember previous passwords to prevent reuse',
            remediation=f'Set password history to remember at least {required} passwords',
            evidence=f'Passwords remembered: {current}'
        )

    def check_lockout_threshold(self, policy: PasswordPolicy) -> CheckResult:
        """Check account lockout threshold."""
        required = self.requirements['lockout_threshold']
        current = policy.lockout_threshold

        if current is None:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'
            current_str = 'Not configured'
        elif current <= required:
            status = 'COMPLIANT'
            severity = 'INFO'
            current_str = f'{current} attempts'
        elif current <= required + 3:
            status = 'PARTIAL'
            severity = 'LOW'
            current_str = f'{current} attempts'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'
            current_str = f'{current} attempts'

        return CheckResult(
            check_id='PWD-008',
            check_name='Account Lockout Threshold',
            status=status,
            severity=severity,
            current_value=current_str,
            expected_value=f'<= {required} attempts',
            description='Accounts should lock after failed login attempts',
            remediation=f'Set account lockout threshold to {required} or fewer attempts',
            evidence=f'Current threshold: {current_str}'
        )

    def check_lockout_duration(self, policy: PasswordPolicy) -> CheckResult:
        """Check account lockout duration."""
        required = self.requirements['lockout_duration_minutes']
        current = policy.lockout_duration_minutes

        if current is None:
            status = 'NON_COMPLIANT'
            severity = 'HIGH'
            current_str = 'Not configured'
        elif current >= required:
            status = 'COMPLIANT'
            severity = 'INFO'
            current_str = f'{current} minutes'
        elif current >= required // 2:
            status = 'PARTIAL'
            severity = 'LOW'
            current_str = f'{current} minutes'
        else:
            status = 'NON_COMPLIANT'
            severity = 'MEDIUM'
            current_str = f'{current} minutes'

        return CheckResult(
            check_id='PWD-009',
            check_name='Account Lockout Duration',
            status=status,
            severity=severity,
            current_value=current_str,
            expected_value=f'>= {required} minutes',
            description='Locked accounts should remain locked for sufficient time',
            remediation=f'Set account lockout duration to at least {required} minutes',
            evidence=f'Current duration: {current_str}'
        )

    def check_policy(self, policy: PasswordPolicy) -> List[CheckResult]:
        """
        Run all password policy checks.

        Args:
            policy: The password policy to check

        Returns:
            List of check results
        """
        checks = [
            self.check_min_length(policy),
            self.check_complexity_uppercase(policy),
            self.check_complexity_lowercase(policy),
            self.check_complexity_numbers(policy),
            self.check_complexity_special(policy),
            self.check_max_age(policy),
            self.check_history(policy),
            self.check_lockout_threshold(policy),
            self.check_lockout_duration(policy)
        ]
        return checks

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

    def validate_password(self, password: str) -> Dict:
        """
        Validate a password against requirements.

        Args:
            password: The password to validate

        Returns:
            Dictionary with validation results
        """
        results = {
            'valid': True,
            'issues': [],
            'strength': 'WEAK'
        }

        req = self.requirements

        # Check length
        if len(password) < req['min_length']:
            results['valid'] = False
            results['issues'].append(f"Password must be at least {req['min_length']} characters")

        if len(password) > req['max_length']:
            results['valid'] = False
            results['issues'].append(f"Password must not exceed {req['max_length']} characters")

        # Check complexity
        if req['require_uppercase'] and not re.search(r'[A-Z]', password):
            results['valid'] = False
            results['issues'].append("Password must contain at least one uppercase letter")

        if req['require_lowercase'] and not re.search(r'[a-z]', password):
            results['valid'] = False
            results['issues'].append("Password must contain at least one lowercase letter")

        if req['require_numbers'] and not re.search(r'\d', password):
            results['valid'] = False
            results['issues'].append("Password must contain at least one number")

        if req['require_special'] and not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            results['valid'] = False
            results['issues'].append("Password must contain at least one special character")

        # Calculate strength
        strength_score = 0
        if len(password) >= 12:
            strength_score += 1
        if len(password) >= 16:
            strength_score += 1
        if re.search(r'[A-Z]', password):
            strength_score += 1
        if re.search(r'[a-z]', password):
            strength_score += 1
        if re.search(r'\d', password):
            strength_score += 1
        if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            strength_score += 1

        if strength_score >= 5:
            results['strength'] = 'STRONG'
        elif strength_score >= 3:
            results['strength'] = 'MEDIUM'
        else:
            results['strength'] = 'WEAK'

        return results
