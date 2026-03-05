#!/usr/bin/env python3
"""
Compliance Automation Tool - Main Application
==============================================
Automated compliance checking for security policies.

Author: Abdulkarim Alqahtani
"""

import json
import sys
from pathlib import Path
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

from src.password_checker import PasswordChecker, PasswordPolicy
from src.access_auditor import AccessAuditor, AccessControlConfig, UserAccount
from src.config_reviewer import ConfigReviewer, SystemConfig
from src.compliance_engine import ComplianceEngine
from src.report_generator import ReportGenerator


def load_sample_data():
    """Load sample data for demonstration."""
    # Sample Password Policy
    password_policy = PasswordPolicy(
        min_length=8,
        max_length=128,
        require_uppercase=True,
        require_lowercase=True,
        require_numbers=True,
        require_special=False,
        max_age_days=120,
        min_age_days=1,
        history_count=6,
        lockout_threshold=10,
        lockout_duration_minutes=15
    )

    # Sample Access Control Config
    access_config = AccessControlConfig(
        mfa_enabled=False,
        mfa_required_for_admins=True,
        session_timeout_minutes=30,
        max_failed_logins=10,
        concurrent_sessions_allowed=True,
        max_concurrent_sessions=5
    )

    # Sample Users
    users = [
        UserAccount(
            user_id="USR001",
            username="admin",
            email="admin@company.com",
            status="active",
            privilege_level="admin",
            mfa_enabled=True,
            last_login="2025-02-01",
            groups=["administrators", "it-security"]
        ),
        UserAccount(
            user_id="USR002",
            username="john.doe",
            email="john.doe@company.com",
            status="active",
            privilege_level="standard",
            mfa_enabled=False,
            last_login="2025-01-15",
            groups=["users", "engineering"]
        ),
        UserAccount(
            user_id="USR003",
            username="jane.smith",
            email="jane.smith@company.com",
            status="active",
            privilege_level="elevated",
            mfa_enabled=False,
            last_login="2024-10-01",
            groups=["users", "finance"]
        ),
        UserAccount(
            user_id="USR004",
            username="service_account",
            email="svc@company.com",
            status="active",
            privilege_level="admin",
            mfa_enabled=False,
            last_login=None,
            groups=["service-accounts"]
        )
    ]

    # Sample System Configs
    system_configs = [
        SystemConfig(
            system_id="SRV001",
            system_name="Production Database Server",
            system_type="server",
            os_type="Linux",
            os_version="Ubuntu 22.04",
            encryption_at_rest=True,
            encryption_in_transit=True,
            tls_version="1.3",
            logging_enabled=True,
            log_retention_days=365,
            audit_logging=True,
            auto_updates_enabled=True,
            pending_updates=0,
            antivirus_installed=True,
            antivirus_updated=True,
            firewall_enabled=True,
            backup_enabled=True,
            backup_frequency_days=1,
            backup_tested=True
        ),
        SystemConfig(
            system_id="SRV002",
            system_name="Web Application Server",
            system_type="server",
            os_type="Linux",
            os_version="CentOS 7",
            encryption_at_rest=False,
            encryption_in_transit=True,
            tls_version="1.2",
            logging_enabled=True,
            log_retention_days=90,
            audit_logging=False,
            auto_updates_enabled=False,
            pending_updates=12,
            antivirus_installed=True,
            antivirus_updated=False,
            firewall_enabled=True,
            backup_enabled=True,
            backup_frequency_days=7,
            backup_tested=False,
            unnecessary_services=["telnet", "ftp"]
        ),
        SystemConfig(
            system_id="WKS001",
            system_name="Developer Workstation",
            system_type="workstation",
            os_type="Windows",
            os_version="Windows 11",
            encryption_at_rest=True,
            encryption_in_transit=True,
            tls_version="1.2",
            logging_enabled=False,
            log_retention_days=30,
            auto_updates_enabled=True,
            pending_updates=3,
            antivirus_installed=True,
            antivirus_updated=True,
            firewall_enabled=True,
            edr_installed=True,
            backup_enabled=False
        )
    ]

    return password_policy, access_config, users, system_configs


def main():
    """Main application entry point."""
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'=' * 70}")
    print(f"{'COMPLIANCE AUTOMATION TOOL'.center(70)}")
    print(f"{'Automated Security Policy Compliance Checker'.center(70)}")
    print(f"{'=' * 70}\n")

    # Load sample data
    print(f"{Fore.CYAN}Loading sample data...")
    password_policy, access_config, users, system_configs = load_sample_data()
    print(f"{Fore.GREEN}✓ Loaded sample data")

    # Initialize compliance engine
    engine = ComplianceEngine(framework='ISO27001')
    print(f"{Fore.GREEN}✓ Compliance engine initialized (ISO 27001)")

    # Run full assessment
    print(f"\n{Fore.CYAN}Running compliance assessment...")
    report = engine.run_full_assessment(
        password_policy=password_policy,
        access_config=access_config,
        users=users,
        system_configs=system_configs,
        organization="Sample Organization"
    )
    print(f"{Fore.GREEN}✓ Assessment complete")

    # Initialize report generator
    reporter = ReportGenerator()

    # Display summary
    reporter.print_summary(report)

    # Interactive menu
    while True:
        print(f"\n{Fore.CYAN}{Style.BRIGHT}Report Options:")
        print(f"{Fore.WHITE}1. View full detailed report")
        print(f"{Fore.WHITE}2. View remediation plan")
        print(f"{Fore.WHITE}3. Export to JSON")
        print(f"{Fore.WHITE}4. Export to CSV")
        print(f"{Fore.WHITE}5. Export to HTML")
        print(f"{Fore.WHITE}6. Run new assessment")
        print(f"{Fore.WHITE}7. Exit")

        choice = input(f"\n{Fore.YELLOW}Select option (1-7): {Fore.WHITE}").strip()

        if choice == '1':
            reporter.print_full_report(report)

        elif choice == '2':
            reporter.print_remediation_plan(report)

        elif choice == '3':
            filename = input(f"{Fore.YELLOW}Filename (default: compliance_report.json): {Fore.WHITE}").strip()
            if not filename:
                filename = 'compliance_report.json'
            if not filename.endswith('.json'):
                filename += '.json'
            reporter.export_to_json(report, filename)

        elif choice == '4':
            filename = input(f"{Fore.YELLOW}Filename (default: compliance_report.csv): {Fore.WHITE}").strip()
            if not filename:
                filename = 'compliance_report.csv'
            if not filename.endswith('.csv'):
                filename += '.csv'
            reporter.export_to_csv(report, filename)

        elif choice == '5':
            filename = input(f"{Fore.YELLOW}Filename (default: compliance_report.html): {Fore.WHITE}").strip()
            if not filename:
                filename = 'compliance_report.html'
            if not filename.endswith('.html'):
                filename += '.html'
            reporter.export_to_html(report, filename)

        elif choice == '6':
            print(f"\n{Fore.CYAN}Re-running assessment...")
            report = engine.run_full_assessment(
                password_policy=password_policy,
                access_config=access_config,
                users=users,
                system_configs=system_configs,
                organization="Sample Organization"
            )
            reporter.print_summary(report)

        elif choice == '7':
            print(f"\n{Fore.CYAN}Thank you for using Compliance Automation Tool!")
            print(f"{Fore.GREEN}Stay compliant! ✓\n")
            break

        else:
            print(f"{Fore.RED}Invalid option. Please select 1-7.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}Assessment interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Fore.RED}Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
