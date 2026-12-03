import unittest

from domain.untrusted import MAX_TEXT, printable


class TestPrintable(unittest.TestCase):

    def test_ordinary_text_is_unchanged(self):
        self.assertEqual(printable('https://shop.example/café – 200'), 'https://shop.example/café – 200')

    def test_control_characters_are_shown_as_escapes(self):
        self.assertEqual(printable('a\nb\rc\x1b[31md\x00\x7f'), 'a\\x0ab\\x0dc\\x1b[31md\\x00\\x7f')

    def test_text_direction_characters_are_shown_as_escapes(self):
        self.assertEqual(printable('/x‮php.exe⁦‏'), '/x\\u202ephp.exe\\u2066\\u200f')

    def test_line_and_paragraph_separators_are_shown_as_escapes(self):
        self.assertEqual(printable('a b c\x85'), 'a\\u2028b\\u2029c\\x85')

    def test_long_values_are_cut_with_an_ellipsis(self):
        self.assertEqual(MAX_TEXT, 200)
        cut = printable('a' * 500)
        self.assertEqual(cut, 'a' * 199 + '…')

    def test_a_value_exactly_at_the_limit_is_not_cut(self):
        self.assertEqual(printable('a' * MAX_TEXT), 'a' * MAX_TEXT)

    def test_cutting_never_splits_an_escape(self):
        cut = printable('a' * 196 + '\n' * 10)
        self.assertEqual(cut, 'a' * 196 + '…')
        self.assertLessEqual(len(printable('\n' * 100)), MAX_TEXT)
        self.assertTrue(printable('\n' * 100).endswith('\\x0a…'))


if __name__ == '__main__':
    unittest.main()
