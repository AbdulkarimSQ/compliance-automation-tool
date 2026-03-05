"""
Report Generator
================
Generate formatted compliance reports in various formats.
"""

from typing import List, Dict
from datetime import datetime
import json
import csv

from colorama import Fore, Style, init

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.password_checker import CheckResult
from src.compliance_engine import ComplianceReport

# Initialize colorama
init(autoreset=True)


class ReportGenerator:
    """Generate and format compliance reports."""

    def __init__(self):
        self.report_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _get_status_color(self, status: str) -> str:
        """Get color for status."""
        colors = {
            'COMPLIANT': Fore.GREEN,
            'PARTIAL': Fore.YELLOW,
            'NON_COMPLIANT': Fore.RED,
            'NOT_APPLICABLE': Fore.WHITE
        }
        return colors.get(status, Fore.WHITE)

    def _get_severity_color(self, severity: str) -> str:
        """Get color for severity."""
        colors = {
            'CRITICAL': Fore.RED + Style.BRIGHT,
            'HIGH': Fore.RED,
            'MEDIUM': Fore.YELLOW,
            'LOW': Fore.CYAN,
            'INFO': Fore.WHITE
        }
        return colors.get(severity, Fore.WHITE)

    def _get_score_color(self, score: float) -> str:
        """Get color based on score."""
        if score >= 90:
            return Fore.GREEN
        elif score >= 70:
            return Fore.YELLOW
        elif score >= 50:
            return Fore.YELLOW + Style.DIM
        else:
            return Fore.RED

    def print_header(self, title: str):
        """Print formatted header."""
        print(f"\n{Fore.CYAN}{'=' * 70}")
        print(f"{Style.BRIGHT}{title.center(70)}")
        print(f"{'=' * 70}{Style.RESET_ALL}")

    def print_summary(self, report: ComplianceReport):
        """Print compliance summary."""
        self.print_header("COMPLIANCE ASSESSMENT SUMMARY")

        print(f"\n{Fore.WHITE}Report ID: {report.report_id}")
        print(f"Date: {report.report_date}")
        print(f"Framework: {report.framework}")
        print(f"Organization: {report.organization}")

        # Overall score
        score_color = self._get_score_color(report.overall_score)
        print(f"\n{Fore.WHITE}{Style.BRIGHT}Overall Compliance Score: {score_color}{report.overall_score}%{Style.RESET_ALL}")

        # Category scores
        print(f"\n{Fore.WHITE}Category Scores:")
        print(f"  Password Policy:      {self._get_score_color(report.password_score)}{report.password_score}%")
        print(f"  Access Control:       {self._get_score_color(report.access_control_score)}{report.access_control_score}%")
        print(f"  System Configuration: {self._get_score_color(report.system_config_score)}{report.system_config_score}%")

        # Check counts
        print(f"\n{Fore.WHITE}Check Results:")
        print(f"  {Fore.GREEN}Passed:  {report.passed_checks}")
        print(f"  {Fore.YELLOW}Partial: {report.partial_checks}")
        print(f"  {Fore.RED}Failed:  {report.failed_checks}")
        print(f"  {Fore.WHITE}Total:   {report.total_checks}")

        # Findings by severity
        print(f"\n{Fore.WHITE}Findings by Severity:")
        print(f"  {Fore.RED}{Style.BRIGHT}Critical: {report.critical_findings}")
        print(f"  {Fore.RED}High:     {report.high_findings}")
        print(f"  {Fore.YELLOW}Medium:   {report.medium_findings}")
        print(f"  {Fore.CYAN}Low:      {report.low_findings}")

        print(f"\n{Fore.CYAN}{'=' * 70}\n")

    def print_detailed_results(self, results: List[CheckResult], category: str):
        """Print detailed results for a category."""
        print(f"\n{Fore.CYAN}{Style.BRIGHT}{category}")
        print(f"{'-' * 70}")

        for result in results:
            status_color = self._get_status_color(result.status)
            severity_color = self._get_severity_color(result.severity)

            print(f"\n{Fore.WHITE}[{result.check_id}] {result.check_name}")
            print(f"  Status:   {status_color}{result.status}")
            print(f"  Severity: {severity_color}{result.severity}")
            print(f"  Current:  {result.current_value}")
            print(f"  Expected: {result.expected_value}")

            if result.status != 'COMPLIANT' and result.remediation:
                print(f"  {Fore.YELLOW}Remediation: {result.remediation}")

    def print_full_report(self, report: ComplianceReport):
        """Print complete compliance report."""
        self.print_summary(report)

        self.print_detailed_results(report.password_results, "PASSWORD POLICY CHECKS")
        self.print_detailed_results(report.access_results, "ACCESS CONTROL CHECKS")
        self.print_detailed_results(report.config_results, "SYSTEM CONFIGURATION CHECKS")

        # Print remediation priorities
        self.print_remediation_plan(report)

    def print_remediation_plan(self, report: ComplianceReport):
        """Print prioritized remediation plan."""
        self.print_header("REMEDIATION PLAN")

        all_results = report.password_results + report.access_results + report.config_results
        non_compliant = [r for r in all_results if r.status in ['NON_COMPLIANT', 'PARTIAL']]

        if not non_compliant:
            print(f"\n{Fore.GREEN}No remediation required - all checks passed!")
            return

        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        non_compliant.sort(key=lambda x: severity_order.get(x.severity, 5))

        print(f"\n{Fore.WHITE}Priority remediation items ({len(non_compliant)} total):\n")

        for i, result in enumerate(non_compliant, 1):
            severity_color = self._get_severity_color(result.severity)
            print(f"{i}. [{severity_color}{result.severity}{Fore.WHITE}] {result.check_name}")
            print(f"   {Fore.YELLOW}{result.remediation}")
            print()

    def print_check_result(self, result: CheckResult):
        """Print a single check result."""
        status_color = self._get_status_color(result.status)
        severity_color = self._get_severity_color(result.severity)

        print(f"\n{Fore.WHITE}{'─' * 50}")
        print(f"{Fore.WHITE}[{result.check_id}] {Style.BRIGHT}{result.check_name}")
        print(f"{Fore.WHITE}Status:      {status_color}{result.status}")
        print(f"{Fore.WHITE}Severity:    {severity_color}{result.severity}")
        print(f"{Fore.WHITE}Current:     {result.current_value}")
        print(f"{Fore.WHITE}Expected:    {result.expected_value}")
        print(f"{Fore.WHITE}Description: {result.description}")

        if result.status != 'COMPLIANT':
            print(f"{Fore.YELLOW}Remediation: {result.remediation}")

    def export_to_json(self, report: ComplianceReport, filename: str):
        """Export report to JSON file."""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)

        print(f"{Fore.GREEN}Report exported to: {filename}")

    def export_to_csv(self, report: ComplianceReport, filename: str):
        """Export report findings to CSV file."""
        all_results = report.password_results + report.access_results + report.config_results

        headers = [
            'Check ID', 'Check Name', 'Category', 'Status', 'Severity',
            'Current Value', 'Expected Value', 'Description', 'Remediation'
        ]

        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(headers)

            for result in report.password_results:
                writer.writerow([
                    result.check_id, result.check_name, 'Password Policy',
                    result.status, result.severity, result.current_value,
                    result.expected_value, result.description, result.remediation
                ])

            for result in report.access_results:
                writer.writerow([
                    result.check_id, result.check_name, 'Access Control',
                    result.status, result.severity, result.current_value,
                    result.expected_value, result.description, result.remediation
                ])

            for result in report.config_results:
                writer.writerow([
                    result.check_id, result.check_name, 'System Configuration',
                    result.status, result.severity, result.current_value,
                    result.expected_value, result.description, result.remediation
                ])

        print(f"{Fore.GREEN}Report exported to: {filename}")

    def export_to_html(self, report: ComplianceReport, filename: str):
        """Export report to HTML file."""
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Compliance Report - {report.report_id}</title>
    <style>
        body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }}
        h2 {{ color: #34495e; margin-top: 30px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }}
        .card {{ background: #f8f9fa; padding: 20px; border-radius: 8px; text-align: center; }}
        .score {{ font-size: 2.5em; font-weight: bold; }}
        .score.high {{ color: #27ae60; }}
        .score.medium {{ color: #f39c12; }}
        .score.low {{ color: #e74c3c; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #3498db; color: white; }}
        tr:hover {{ background: #f5f5f5; }}
        .status-compliant {{ color: #27ae60; font-weight: bold; }}
        .status-partial {{ color: #f39c12; font-weight: bold; }}
        .status-non_compliant {{ color: #e74c3c; font-weight: bold; }}
        .severity-critical {{ background: #e74c3c; color: white; padding: 3px 8px; border-radius: 3px; }}
        .severity-high {{ background: #e67e22; color: white; padding: 3px 8px; border-radius: 3px; }}
        .severity-medium {{ background: #f1c40f; color: black; padding: 3px 8px; border-radius: 3px; }}
        .severity-low {{ background: #3498db; color: white; padding: 3px 8px; border-radius: 3px; }}
        .footer {{ margin-top: 30px; text-align: center; color: #7f8c8d; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Compliance Assessment Report</h1>
        <p><strong>Report ID:</strong> {report.report_id}</p>
        <p><strong>Date:</strong> {report.report_date}</p>
        <p><strong>Framework:</strong> {report.framework}</p>
        <p><strong>Organization:</strong> {report.organization}</p>

        <h2>Compliance Scores</h2>
        <div class="summary">
            <div class="card">
                <div class="score {'high' if report.overall_score >= 70 else 'medium' if report.overall_score >= 50 else 'low'}">{report.overall_score}%</div>
                <div>Overall Score</div>
            </div>
            <div class="card">
                <div class="score {'high' if report.password_score >= 70 else 'medium' if report.password_score >= 50 else 'low'}">{report.password_score}%</div>
                <div>Password Policy</div>
            </div>
            <div class="card">
                <div class="score {'high' if report.access_control_score >= 70 else 'medium' if report.access_control_score >= 50 else 'low'}">{report.access_control_score}%</div>
                <div>Access Control</div>
            </div>
            <div class="card">
                <div class="score {'high' if report.system_config_score >= 70 else 'medium' if report.system_config_score >= 50 else 'low'}">{report.system_config_score}%</div>
                <div>System Config</div>
            </div>
        </div>

        <h2>Summary</h2>
        <div class="summary">
            <div class="card"><strong>{report.passed_checks}</strong><br>Passed</div>
            <div class="card"><strong>{report.partial_checks}</strong><br>Partial</div>
            <div class="card"><strong>{report.failed_checks}</strong><br>Failed</div>
            <div class="card"><strong>{report.total_checks}</strong><br>Total Checks</div>
        </div>

        <h2>Findings by Severity</h2>
        <div class="summary">
            <div class="card"><span class="severity-critical">{report.critical_findings}</span><br>Critical</div>
            <div class="card"><span class="severity-high">{report.high_findings}</span><br>High</div>
            <div class="card"><span class="severity-medium">{report.medium_findings}</span><br>Medium</div>
            <div class="card"><span class="severity-low">{report.low_findings}</span><br>Low</div>
        </div>

        <h2>Detailed Findings</h2>
        <table>
            <thead>
                <tr>
                    <th>Check ID</th>
                    <th>Check Name</th>
                    <th>Status</th>
                    <th>Severity</th>
                    <th>Current</th>
                    <th>Expected</th>
                </tr>
            </thead>
            <tbody>
"""
        all_results = report.password_results + report.access_results + report.config_results
        for r in all_results:
            status_class = f"status-{r.status.lower()}"
            severity_class = f"severity-{r.severity.lower()}"
            html_content += f"""
                <tr>
                    <td>{r.check_id}</td>
                    <td>{r.check_name}</td>
                    <td class="{status_class}">{r.status}</td>
                    <td><span class="{severity_class}">{r.severity}</span></td>
                    <td>{r.current_value}</td>
                    <td>{r.expected_value}</td>
                </tr>
"""

        html_content += """
            </tbody>
        </table>

        <div class="footer">
            <p>Generated by Compliance Automation Tool</p>
        </div>
    </div>
</body>
</html>
"""
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)

        print(f"{Fore.GREEN}Report exported to: {filename}")
