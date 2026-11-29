"""Text from an OVA made safe to print to a terminal.

One copy of the rule, because two things need it and they must not drift: the
plugin, for everything it prints that came out of an archive, and
tools/trim-ovf-descriptor.py, whose refusals quote the descriptor it was given.
"""

import unicodedata


def printable(text):
    """Text from the OVA made safe to print to a terminal.

    Archive member names and everything read from a descriptor are untrusted,
    and a terminal acts on the control characters in what it is given: an
    escape sequence can clear the screen, retitle the window or rewrite what
    was printed before. So every C0 and C1 control character (U+0000 to
    U+001F and U+007F to U+009F), except a newline and a tab, is written as a
    visible escape instead, such as \\x1b for ESC. A format character
    (Unicode category Cf), which covers the bidirectional overrides and the
    zero-width characters that make text read differently from how it is
    stored, is written as \\uXXXX. So is a lone surrogate (category Cs),
    which is how a member name that is not valid UTF-8 is read, and which
    could not be printed at all. A backslash is written as two, so that text
    cannot pass for one of these escapes.
    """
    return ''.join(_printable_character(character) for character in str(text))


def _printable_character(character):
    if character == '\\':
        return '\\\\'
    if character in '\n\t':
        return character
    code = ord(character)
    if code < 0x20 or 0x7f <= code <= 0x9f:
        return '\\x%02x' % code
    if unicodedata.category(character) in ('Cf', 'Cs'):
        return '\\u%04x' % code if code <= 0xffff else '\\U%08x' % code
    return character
