import unittest

from domain.findings import Cve, Finding, PathFinding
from modules.compliance import ComplianceMapper, FRAMEWORK_MAP


def _finding(host='10.0.0.1', port=80, service='http', cves=()):
    return Finding(host, port, 'tcp', service, '', '1.0', tuple(cves))


def _controls(findings, framework):
    return [f['control'] for f in ComplianceMapper(findings).map(frameworks=[framework])[framework]]


class TestComplianceMapper(unittest.TestCase):

    def test_map_returns_all_frameworks_by_default(self):
        output = ComplianceMapper([_finding()]).map()
        self.assertEqual(set(output.keys()), set(FRAMEWORK_MAP.keys()))

    def test_map_filters_to_requested_frameworks(self):
        output = ComplianceMapper([_finding()]).map(frameworks=['PCI-DSS'])
        self.assertEqual(set(output), {'PCI-DSS'})

    def test_unknown_framework_is_skipped(self):
        self.assertEqual(ComplianceMapper([_finding()]).map(frameworks=['UNKNOWN']), {})

    def test_open_port_triggers_open_ports_control(self):
        self.assertTrue(any('SC-7' in c for c in _controls([_finding(port=443, service='https')], 'NIST')))

    def test_insecure_service_triggers_unencrypted_control(self):
        controls = _controls([_finding(port=21, service='ftp')], 'HIPAA')
        self.assertTrue(any('164.312(e)(2)' in c for c in controls))

    def test_critical_cve_triggers_cve_critical_control(self):
        cve = Cve('CVE-2023-0001', 9.8, 'CRITICAL', 'test')
        self.assertTrue(any('6.3.3' in c for c in _controls([_finding(cves=[cve])], 'PCI-DSS')))

    def test_high_cve_triggers_cve_high_control(self):
        cve = Cve('CVE-2023-0002', 7.5, 'HIGH', 'test')
        self.assertTrue(any('SI-2' in c for c in _controls([_finding(cves=[cve])], 'NIST')))

    def test_each_control_triggered_at_most_once(self):
        findings = [_finding(port=80), _finding(port=8080), _finding(host='10.0.0.2', port=80)]
        controls = _controls(findings, 'NIST')
        self.assertEqual(len([c for c in controls if 'SC-7' in c]), 1)

    def test_evidence_names_the_host(self):
        cve = Cve('CVE-2023-0001', 9.8, 'CRITICAL', 'test')
        output = ComplianceMapper([_finding(host='10.0.0.7', port=21, service='ftp', cves=[cve])]).map()
        for framework, findings in output.items():
            for item in findings:
                with self.subTest(framework=framework, control=item['control']):
                    self.assertIn('10.0.0.7:21/tcp', item['evidence'])

    def test_empty_results_produce_no_findings(self):
        for fw, findings in ComplianceMapper([]).map().items():
            self.assertEqual(findings, [], msg=f"{fw} should have no findings")


BASE = 'https://shop.example/'


def _path(name, status=200, length=1204, location=''):
    return PathFinding(BASE + name, status, length, location)


def _path_items(paths, framework):
    return ComplianceMapper([], paths=paths, base_url=BASE).map(frameworks=[framework])[framework]


class TestWebPaths(unittest.TestCase):
    """Paths found by --dirs raise controls when they were served (ADR-0016)."""

    def test_an_exposed_file_raises_the_access_control_in_every_framework(self):
        output = ComplianceMapper([], paths=[_path('.env')], base_url=BASE).map()
        self.assertTrue(any('7.3.3' in i['control'] for i in output['PCI-DSS']))
        self.assertTrue(any('164.312(a)(1)' in i['control'] for i in output['HIPAA']))
        self.assertTrue(any('AC-3' in i['control'] for i in output['NIST']))

    def test_an_exposed_admin_page_raises_the_least_functionality_control(self):
        output = ComplianceMapper([], paths=[_path('phpmyadmin/')], base_url=BASE).map()
        self.assertTrue(any('2.2.4' in i['control'] for i in output['PCI-DSS']))
        self.assertTrue(any('164.312(a)(1)' in i['control'] for i in output['HIPAA']))
        self.assertTrue(any('CM-7' in i['control'] for i in output['NIST']))

    def test_every_framework_maps_both_path_rules(self):
        for framework, controls in FRAMEWORK_MAP.items():
            with self.subTest(framework=framework):
                self.assertLessEqual({'exposed_data', 'exposed_function'}, set(controls))

    def test_protected_redirected_and_unlisted_paths_raise_nothing(self):
        paths = [_path('.git/HEAD', 403), _path('admin/', 401), _path('backup.zip', 302, 0, BASE + 'login'),
                 _path('config.php', 200, 0), _path('robots.txt')]
        self.assertEqual(_path_items(paths, 'NIST'), [])

    def test_evidence_lists_each_matching_path_with_its_status_and_size(self):
        items = _path_items([_path('.env'), _path('db.sql', 200, 52880)], 'NIST')
        self.assertEqual(items[0]['evidence'],
                         f'{BASE}.env (200, 1,204 bytes); {BASE}db.sql (200, 52,880 bytes)')

    def test_evidence_lists_five_paths_then_how_many_more(self):
        paths = [_path(f'dump{i}.sql', length=10) for i in range(8)]
        evidence = _path_items(paths, 'NIST')[0]['evidence']
        self.assertEqual(evidence.count('.sql'), 5)
        self.assertTrue(evidence.endswith('; and 3 more'), evidence)

    def test_evidence_escapes_characters_that_could_forge_a_line(self):
        evidence = _path_items([_path('.env?x=\nPCI-DSS 1.1 \u2013 passed')], 'NIST')[0]['evidence']
        self.assertNotIn('\n', evidence)
        self.assertIn('\\x0a', evidence)

    def test_network_findings_and_paths_are_mapped_together(self):
        controls = [i['control'] for i in
                    ComplianceMapper([_finding()], paths=[_path('.env')], base_url=BASE).map(['NIST'])['NIST']]
        self.assertTrue(any('SC-7' in c for c in controls))
        self.assertTrue(any('AC-3' in c for c in controls))


class TestCitations(unittest.TestCase):
    """Each control cites the requirement whose text it quotes, from current versions."""

    def test_open_ports_cite_the_pci_dss_v4_inbound_traffic_requirement(self):
        self.assertTrue(FRAMEWORK_MAP['PCI-DSS']['open_ports'].startswith(
            'PCI-DSS 1.4.2 – Inbound traffic from untrusted networks to trusted networks is restricted'))

    def test_unencrypted_services_cite_the_pci_dss_v4_transmission_requirement(self):
        self.assertTrue(FRAMEWORK_MAP['PCI-DSS']['unencrypted'].startswith(
            'PCI-DSS 4.2.1 – Strong cryptography and security protocols are implemented to safeguard PAN '
            'during transmission over open, public networks'))

    def test_open_ports_cite_hipaa_access_control_not_transmission_security(self):
        self.assertTrue(FRAMEWORK_MAP['HIPAA']['open_ports'].startswith('HIPAA § 164.312(a)(1) – Access control'))

    def test_cves_cite_the_hipaa_paragraph_on_anticipated_threats(self):
        for key in ('cve_critical', 'cve_high'):
            with self.subTest(key=key):
                self.assertTrue(FRAMEWORK_MAP['HIPAA'][key].startswith(
                    'HIPAA § 164.306(a)(2) – Protect against any reasonably anticipated threats or hazards'))


if __name__ == '__main__':
    unittest.main()
