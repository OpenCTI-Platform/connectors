"""Find the names and aliases of every known entity in a text in one pass.

Each name or alias used to be a ``\\b<name>\\b`` regex, run on every chunk of
text, so parsing cost (chunks x names). On a platform with tens of thousands of
entities that dominates the import time. An Aho-Corasick automaton finds every
name in one pass over the text instead, whatever the number of names.

The matcher reproduces what the regexes reported:

- ``\\b`` is checked at both ends of each occurrence, on the original text,
  with the ``re`` definition of a word character (``str.isalnum()`` or ``_``).
- Case-insensitive names compare folded text, where every character stands
  for the characters ``re.IGNORECASE`` treats as equal (see `fold_case`).
- Occurrences of one name do not overlap, as with ``re.finditer``.
- Matches come back in the order the regexes produced them: name by name, in
  the entity's order, then by position.
"""

import functools
import logging
import sys
from typing import Dict, List, Optional, Sequence, Tuple

import ahocorasick
from reportimporter.models import Entity

try:
    # Lower-case code point -> the other lower-case code points
    # re.IGNORECASE treats as equal to it (``ſ`` and ``s``, ``ς`` and ``σ``...)
    from re._casefix import _EXTRA_CASES
except ImportError:  # pragma: no cover - present in CPython 3.11 and later
    _EXTRA_CASES = {}
    logging.getLogger(__name__).warning(
        "re._casefix is not available: names will no longer match the few "
        "characters re.IGNORECASE finds equal beyond their lower case "
        "(such as 'ſ' and 's')"
    )

Span = Tuple[int, int]
EntityMatches = List[Tuple[str, Span]]


@functools.lru_cache(maxsize=None)
def _fold_table() -> Dict[int, int]:
    """Map each character to one representative of its case group.

    ``re.IGNORECASE`` finds two characters equal when their simple lower cases
    are (``I`` and ``İ`` both give ``i``), or when ``_EXTRA_CASES`` lists them
    together. Each group is represented by its smallest character, so an ASCII
    letter stands for itself in lower case.

    Built on the first non-ASCII text (it takes a fraction of a second), then
    kept for the life of the process.
    """
    representative: Dict[int, int] = {}

    def find(code: int) -> int:
        while representative.get(code, code) != code:
            code = representative[code]
        return code

    for code, others in _EXTRA_CASES.items():
        for other in others:
            first, second = sorted((find(code), find(other)))
            if first != second:
                representative[second] = first

    table = {}
    for code in range(sys.maxunicode + 1):
        # The simple lower case, as re uses: the first character of the full
        # one, which is longer only for ``İ``.
        folded = find(ord(chr(code).lower()[0]))
        if folded != code:
            table[code] = folded
    return table


def fold_case(text: str) -> str:
    """Fold a text for case-insensitive matching, without changing its length.

    Each character is replaced on its own, whatever its neighbours (unlike
    ``str.lower()``, which turns a final ``Σ`` into ``ς``), so offsets in the
    folded text point at the same characters in the original.
    """
    if text.isascii():
        return text.lower()
    return text.translate(_fold_table())


def _is_word_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _is_word_boundary(text: str, position: int) -> bool:
    """Tell whether ``\\b`` matches at this position of the text."""
    before = position > 0 and _is_word_char(text[position - 1])
    after = position < len(text) and _is_word_char(text[position])
    return before != after


class EntityMatcher:
    """Finds the names and aliases of a list of entities in texts."""

    def __init__(self, entities: Sequence[Entity]) -> None:
        # Folded name -> every (entity, pattern) using it. The exact name is
        # kept only for a case-sensitive pattern, to compare after the match.
        payloads: Dict[str, List[Tuple[int, int, Optional[str]]]] = {}
        for entity_index, entity in enumerate(entities):
            for pattern_index, pattern in enumerate(entity.patterns):
                # An empty name would match between any two characters.
                if not pattern.value:
                    continue
                payloads.setdefault(fold_case(pattern.value), []).append(
                    (
                        entity_index,
                        pattern_index,
                        pattern.value if pattern.case_sensitive else None,
                    )
                )

        self._automaton: Optional[ahocorasick.Automaton] = None
        if payloads:
            automaton = ahocorasick.Automaton()
            for folded_value, payload in payloads.items():
                automaton.add_word(folded_value, (len(folded_value), payload))
            automaton.make_automaton()
            self._automaton = automaton

    def find(self, text: str) -> Dict[int, EntityMatches]:
        """Find the entities named in a text.

        Returns, by index of the entity in the list given to the constructor,
        the matched text and span of each occurrence, in the order the
        entity's regexes would have produced them. An entity that is not
        named in the text has no key. Keys come in increasing entity index,
        so iterating the result follows the entity list.
        """
        if self._automaton is None or not text:
            return {}

        spans_by_pattern: Dict[Tuple[int, int], List[Span]] = {}
        for end_index, (length, payload) in self._automaton.iter(fold_case(text)):
            end = end_index + 1
            start = end - length
            if not _is_word_boundary(text, start) or not _is_word_boundary(text, end):
                continue
            for entity_index, pattern_index, exact_value in payload:
                if exact_value is not None and text[start:end] != exact_value:
                    continue
                spans_by_pattern.setdefault((entity_index, pattern_index), []).append(
                    (start, end)
                )

        matches: Dict[int, EntityMatches] = {}
        # Sorting the keys orders by entity, then pattern, as the regexes ran.
        for entity_index, pattern_index in sorted(spans_by_pattern):
            entity_matches = matches.setdefault(entity_index, [])
            # The automaton reports by end position; every occurrence of one
            # pattern has the same length, so that is also by start. Keep the
            # non-overlapping ones, leftmost first, as re.finditer does.
            previous_end = -1
            for start, end in spans_by_pattern[(entity_index, pattern_index)]:
                if start >= previous_end:
                    entity_matches.append((text[start:end], (start, end)))
                    previous_end = end
        return matches
