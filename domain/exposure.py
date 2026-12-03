"""Which found web paths expose data or functions, judged by name alone (ADR-0016)."""
from typing import Literal, Sequence

from domain.findings import PathFinding

Exposure = Literal['exposed_data', 'exposed_function']
EXPOSED_DATA: Exposure = 'exposed_data'
EXPOSED_FUNCTION: Exposure = 'exposed_function'

VERSION_CONTROL = frozenset({'.git', '.svn', '.hg', '.bzr'})
SECRET_FILES = frozenset({'.env', '.htpasswd', 'web.config', 'config.json', 'config.yml', 'config.yaml',
                          'settings.py', 'config.php'})
BACKUP_SUFFIXES = ('.sql', '.bak', '.old', '.zip', '.tar', '.tar.gz', '.tgz', '.7z', '.rar')
DEBUG_PAGES = frozenset({'phpinfo.php', 'info.php', 'server-status', 'server-info', 'debug', 'actuator'})
ADMIN_PAGES = frozenset({'admin', 'administrator', 'phpmyadmin', 'adminer.php', 'manager', 'console',
                         'wp-admin', 'cpanel', 'jenkins'})


def classify(base_url: str, url: str) -> Exposure | None:
    """What the path below base_url exposes, by its name; None if it isn't on the lists."""
    if not url.startswith(base_url):
        return None
    path = url[len(base_url):].split('?', 1)[0].split('#', 1)[0].lower()
    segments = [s for s in path.split('/') if s]
    if not segments:
        return None
    last = segments[-1]
    if VERSION_CONTROL.intersection(segments) or last in SECRET_FILES or last.endswith(BACKUP_SUFFIXES):
        return EXPOSED_DATA
    if last in DEBUG_PAGES or last in ADMIN_PAGES:
        return EXPOSED_FUNCTION
    return None


def exposures(base_url: str, paths: Sequence[PathFinding]) -> dict[Exposure, list[PathFinding]]:
    """Paths served to an anonymous request with a non-empty body, grouped by what they expose."""
    grouped: dict[Exposure, list[PathFinding]] = {EXPOSED_DATA: [], EXPOSED_FUNCTION: []}
    for path in paths:
        kind = classify(base_url, path.url) if 200 <= path.status < 300 and path.length > 0 else None
        if kind is not None:
            grouped[kind].append(path)
    return {kind: found for kind, found in grouped.items() if found}
