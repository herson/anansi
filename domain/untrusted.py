"""Text from a scanned server, made safe to print in a report (ADR-0016)."""
import unicodedata

MAX_TEXT = 200

_DIRECTION_MARKS = frozenset('؜‎‏‪‫‬‭‮⁦⁧⁨⁩')


def printable(value: str) -> str:
    """value with control, line-breaking and text-direction characters escaped, cut to MAX_TEXT."""
    pieces = [_escape(ch) for ch in value]
    if sum(map(len, pieces)) <= MAX_TEXT:
        return ''.join(pieces)
    kept, size = [], 0
    for piece in pieces:
        if size + len(piece) > MAX_TEXT - 1:
            break
        kept.append(piece)
        size += len(piece)
    return ''.join(kept) + '…'


def _escape(ch: str) -> str:
    if ch in _DIRECTION_MARKS or unicodedata.category(ch) in ('Cc', 'Zl', 'Zp'):
        return f'\\x{ord(ch):02x}' if ord(ch) < 0x100 else f'\\u{ord(ch):04x}'
    return ch
