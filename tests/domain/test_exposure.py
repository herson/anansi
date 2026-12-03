import unittest

from domain.exposure import EXPOSED_DATA, EXPOSED_FUNCTION, classify, exposures
from domain.findings import PathFinding

BASE = 'https://shop.example/'


def _kind(path, base=BASE):
    return classify(base, base + path)


class TestClassify(unittest.TestCase):

    def test_version_control_directories_expose_data_in_any_segment(self):
        for path in ('.git/', '.git/HEAD', '.svn/entries', 'app/.hg/store', '.bzr/'):
            with self.subTest(path=path):
                self.assertEqual(_kind(path), EXPOSED_DATA)

    def test_secrets_and_configuration_files_expose_data(self):
        for path in ('.env', '.htpasswd', 'web.config', 'config.json', 'config.yml', 'config.yaml',
                     'settings.py', 'config.php', 'app/config.json'):
            with self.subTest(path=path):
                self.assertEqual(_kind(path), EXPOSED_DATA)

    def test_backups_and_dumps_expose_data_by_suffix(self):
        for path in ('db.sql', 'index.php.bak', 'site.old', 'backup.zip', 'site.tar', 'db.tar.gz',
                     'www.tgz', 'all.7z', 'files.rar', '.env.bak'):
            with self.subTest(path=path):
                self.assertEqual(_kind(path), EXPOSED_DATA)

    def test_debug_and_status_pages_expose_function(self):
        for path in ('phpinfo.php', 'info.php', 'server-status', 'server-info', 'debug/', 'actuator/'):
            with self.subTest(path=path):
                self.assertEqual(_kind(path), EXPOSED_FUNCTION)

    def test_admin_interfaces_expose_function(self):
        for path in ('admin/', 'administrator/', 'phpmyadmin/', 'adminer.php', 'manager/', 'console',
                     'wp-admin/', 'cpanel/', 'jenkins/'):
            with self.subTest(path=path):
                self.assertEqual(_kind(path), EXPOSED_FUNCTION)

    def test_names_must_match_a_whole_segment(self):
        for path in ('myadmin/', 'admin-guide', 'git/', 'my.git.txt', 'environment', 'debugger'):
            with self.subTest(path=path):
                self.assertIsNone(_kind(path))

    def test_paths_not_on_the_lists_match_nothing(self):
        for path in ('login', 'signin', 'robots.txt', 'actuator/health', '.DS_Store', 'admin.php', ''):
            with self.subTest(path=path):
                self.assertIsNone(_kind(path))

    def test_matching_ignores_case_query_fragment_and_trailing_slash(self):
        self.assertEqual(_kind('.GIT/HEAD'), EXPOSED_DATA)
        self.assertEqual(_kind('Admin/'), EXPOSED_FUNCTION)
        self.assertEqual(_kind('.env?download=1'), EXPOSED_DATA)
        self.assertEqual(_kind('backup.ZIP#top'), EXPOSED_DATA)
        self.assertEqual(_kind('phpmyadmin//'), EXPOSED_FUNCTION)

    def test_only_the_part_below_the_scanned_url_is_classified(self):
        base = 'https://shop.example/admin/'
        self.assertIsNone(classify(base, base + 'index.html'))
        self.assertEqual(classify(base, base + '.env'), EXPOSED_DATA)

    def test_a_url_outside_the_scanned_url_matches_nothing(self):
        self.assertIsNone(classify(BASE, 'https://elsewhere.example/.env'))


class TestExposures(unittest.TestCase):

    def test_only_non_empty_2xx_answers_count(self):
        served = PathFinding(BASE + '.env', 200, 120)
        paths = [served,
                 PathFinding(BASE + '.git/HEAD', 403, 300),
                 PathFinding(BASE + 'admin/', 401, 50),
                 PathFinding(BASE + 'backup.zip', 302, 0, BASE + 'login'),
                 PathFinding(BASE + 'db.sql', 500, 900),
                 PathFinding(BASE + 'config.php', 200, 0),
                 PathFinding(BASE + 'web.config', 204, 0)]
        self.assertEqual(exposures(BASE, paths), {EXPOSED_DATA: [served]})

    def test_groups_matching_paths_by_rule_data_first_in_scan_order(self):
        admin = PathFinding(BASE + 'admin/', 200, 10)
        env = PathFinding(BASE + '.env', 200, 20)
        dump = PathFinding(BASE + 'db.sql', 206, 30)
        robots = PathFinding(BASE + 'robots.txt', 200, 40)
        self.assertEqual(list(exposures(BASE, [admin, env, robots, dump]).items()),
                         [(EXPOSED_DATA, [env, dump]), (EXPOSED_FUNCTION, [admin])])

    def test_no_paths_no_exposures(self):
        self.assertEqual(exposures(BASE, []), {})


if __name__ == '__main__':
    unittest.main()
