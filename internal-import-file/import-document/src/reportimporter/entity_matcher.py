"""Find the names and aliases of every known entity in a text in one pass.

Each name or alias used to be a ``\\b<name>\\b`` regex, run on every chunk of
text, so parsing cost (chunks x names). On a platform with tens of thousands of
entities that dominates the import time. An Aho-Corasick automaton finds every
name in one pass over the text instead, whatever the number of names.

The matcher reproduces what the regexes reported:

- ``\\b`` is checked at both ends of each occurrence, on the original text,
  with the ``re`` definition of a word character (``str.isalnum()`` or ``_``).
- Case-insensitive names compare lower-cased text. ``re.IGNORECASE`` also
  equates a few rare characters (the Kelvin sign and ``k``, the long s and
  ``s``), which this does not.
- Occurrences of one name do not overlap, as with ``re.finditer``.
- Matches come back in the order the regexes produced them: name by name, in
  the entity's order, then by position.
"""

from typing import Dict, List, Optional, Sequence, Tuple

import ahocorasick
from reportimporter.models import Entity

Span = Tuple[int, int]
EntityMatches = List[Tuple[str, Span]]


def fold_case(text: str) -> str:
    """Lower-case a text without changing its length.

    Offsets in the folded text must point at the same characters in the
    original. ``str.lower()`` only changes the length for a character whose
    lower case takes two (``İ``), which is then kept as is.
    """
    lowered = text.lower()
    if len(lowered) == len(text):
        return lowered
    return "".join(
        lower if len(lower) == 1 else char
        for char, lower in ((char, char.lower()) for char in text)
    )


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
            for pattern_index, (value, case_sensitive) in enumerate(entity.patterns):
                if not value:
                    continue
                payloads.setdefault(fold_case(value), []).append(
                    (entity_index, pattern_index, value if case_sensitive else None)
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
        named in the text has no key.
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
