"""Maps scan findings and found web paths to PCI-DSS, HIPAA, and NIST framework controls."""
from typing import Iterable, Sequence

from domain.exposure import exposures
from domain.findings import Finding, PathFinding
from domain.untrusted import printable

Triggered = list[dict[str, str]]

MAX_EVIDENCE_PATHS = 5

INSECURE_SERVICES = {'ftp', 'telnet', 'http', 'rsh', 'rlogin', 'rexec', 'tftp', 'snmp'}

_PCI_DSS = {
    'open_ports':   'PCI-DSS 1.4.2 – Inbound traffic from untrusted networks to trusted networks is restricted',
    'unencrypted':  'PCI-DSS 4.2.1 – Strong cryptography and security protocols are implemented to safeguard PAN '
                    'during transmission over open, public networks',
    'cve_critical': 'PCI-DSS 6.3.3 – Protect all system components by installing applicable security patches/updates',
    'cve_high':     'PCI-DSS 6.3.3 – Protect all system components by installing applicable security patches/updates',
    'exposed_function': 'PCI-DSS 2.2.4 – Only necessary services, protocols, daemons, and functions are enabled, '
                        'and all unnecessary functionality is removed or disabled',
    'exposed_data': 'PCI-DSS 7.3.3 – The access control system is set to "deny all" by default',
}

_HIPAA = {
    'open_ports':   'HIPAA § 164.312(a)(1) – Access control: allow access to ePHI only to authorized persons '
                    'or software programs',
    'unencrypted':  'HIPAA § 164.312(e)(2)(ii) – Encryption of ePHI in transit',
    'cve_critical': 'HIPAA § 164.306(a)(2) – Protect against any reasonably anticipated threats or hazards '
                    'to the security or integrity of ePHI',
    'cve_high':     'HIPAA § 164.306(a)(2) – Protect against any reasonably anticipated threats or hazards '
                    'to the security or integrity of ePHI',
    'exposed_function': 'HIPAA § 164.312(a)(1) – Access control: allow access to ePHI only to authorized persons '
                        'or software programs',
    'exposed_data': 'HIPAA § 164.312(a)(1) – Access control: allow access to ePHI only to authorized persons '
                    'or software programs',
}

_NIST = {
    'open_ports':   'NIST SP 800-53 SC-7 – Boundary Protection',
    'unencrypted':  'NIST SP 800-53 SC-8 – Transmission Confidentiality and Integrity',
    'cve_critical': 'NIST SP 800-53 SI-2 – Flaw Remediation (Critical severity)',
    'cve_high':     'NIST SP 800-53 SI-2 – Flaw Remediation (High severity)',
    'exposed_function': 'NIST SP 800-53 CM-7 – Least Functionality',
    'exposed_data': 'NIST SP 800-53 AC-3 – Access Enforcement',
}

FRAMEWORK_MAP = {
    'PCI-DSS': _PCI_DSS,
    'HIPAA':   _HIPAA,
    'NIST':    _NIST,
}


class ComplianceMapper:
    def __init__(self, findings: list[Finding], *, paths: Sequence[PathFinding] = (), base_url: str = '') -> None:
        """paths are web paths found under base_url; pass none if the scan couldn't tell a missing page."""
        self.findings = findings
        self.exposures = exposures(base_url, paths)

    def map(self, frameworks: Iterable[str] | None = None) -> dict[str, Triggered]:
        """Return triggered controls per framework.

        Args:
            frameworks: List of framework names to evaluate. Defaults to all three.
        Returns:
            Dict keyed by framework name; each value is a list of
            {'control': str, 'evidence': str} dicts.
        """
        if frameworks is None:
            frameworks = list(FRAMEWORK_MAP.keys())

        output = {}
        for fw in frameworks:
            controls = FRAMEWORK_MAP.get(fw)
            if controls is None:
                continue
            output[fw] = self._evaluate(controls)
        return output

    def _evaluate(self, controls: dict[str, str]) -> Triggered:
        """Return list of triggered control findings for a single framework."""
        triggered: Triggered = []
        seen: set[str] = set()

        def _add(key: str, evidence: str) -> None:
            if key not in seen and key in controls:
                seen.add(key)
                triggered.append({'control': controls[key], 'evidence': evidence})

        for finding in self.findings:
            where = f"{finding.host}:{finding.port}/{finding.protocol}"
            service = finding.service.lower()

            if service:
                _add('open_ports', f"{where} ({service}) is open")

            if service in INSECURE_SERVICES:
                _add('unencrypted', f"{where} runs {service}, an unencrypted protocol")

            for cve in finding.cves:
                score = cve.score if cve.score is not None else 'N/A'
                severity = cve.severity.upper()
                if severity == 'CRITICAL':
                    _add('cve_critical', f"{cve.id} (CVSS {score}) on {where}")
                elif severity == 'HIGH':
                    _add('cve_high', f"{cve.id} (CVSS {score}) on {where}")

        for key, paths in self.exposures.items():
            _add(key, _path_evidence(paths))

        return triggered


def _path_evidence(paths: list[PathFinding]) -> str:
    shown = [f"{printable(p.url)} ({p.status}, {p.length:,} bytes)" for p in paths[:MAX_EVIDENCE_PATHS]]
    if len(paths) > MAX_EVIDENCE_PATHS:
        shown.append(f"and {len(paths) - MAX_EVIDENCE_PATHS} more")
    return "; ".join(shown)
