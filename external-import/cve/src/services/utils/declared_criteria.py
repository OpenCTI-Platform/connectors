from dataclasses import dataclass

VERSION_BOUNDS = (
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)


def criteria_keys(match_criteria: dict) -> frozenset:
    """Return the keys that identify an NVD match criteria.

    A match criteria is identified by its `matchCriteriaId`, and also by its
    CPE pattern with its version bounds, so that an entry without a
    `matchCriteriaId` can still be recognised.

    Args:
        match_criteria: A `cpeMatch` entry of a CVE record, or a `matchString`
            of the CPE Match API. Both name these fields the same way.

    Returns:
        The usable keys, empty when nothing identifies the criteria.
    """
    keys: set = set()
    criteria_id = match_criteria.get("matchCriteriaId")
    if isinstance(criteria_id, str) and criteria_id.strip():
        keys.add(criteria_id)
    pattern = match_criteria.get("criteria")
    if isinstance(pattern, str) and pattern.strip():
        bounds = (match_criteria.get(bound) for bound in VERSION_BOUNDS)
        keys.add(
            (pattern, *(None if bound is None else str(bound) for bound in bounds))
        )
    return frozenset(keys)


@dataclass(frozen=True)
class DeclaredCriteria:
    """What the `configurations` of a CVE record say about its match criteria.

    Attributes:
        vulnerable: Keys of the criteria whose products are vulnerable.
        not_vulnerable: Keys of the criteria the record lists as not vulnerable
            (e.g. the platform a vulnerable application runs on).
        unflagged: Number of entries kept although they have no usable
            `vulnerable` flag.
        unreadable: Number of entries that name no product, hence ignored.
    """

    vulnerable: frozenset
    not_vulnerable: frozenset
    unflagged: int = 0
    unreadable: int = 0

    @classmethod
    def from_cve(cls, cve: dict) -> "DeclaredCriteria | None":
        """Read the `configurations` of a CVE record.

        A criteria marked vulnerable in one configuration is vulnerable, even
        if another configuration marks it as not vulnerable. An entry without a
        usable `vulnerable` flag counts as vulnerable, unless the record marks
        the same criteria as not vulnerable elsewhere.

        Args:
            cve: The `cve` object of an NVD CVE API response.

        Returns:
            None when the record has no configurations (not analysed yet), which
            is not the same as configurations declaring nothing vulnerable.
        """
        configurations = cve.get("configurations")
        if not configurations:
            return None

        vulnerable: set = set()
        not_vulnerable: set = set()
        unflagged_keys: list[frozenset] = []
        unreadable = 0

        def read_list(parent: object, field: str) -> list:
            nonlocal unreadable
            value = parent.get(field) if isinstance(parent, dict) else None
            if not isinstance(value, list):
                unreadable += 1
                return []
            return value

        entries = [
            entry
            for configuration in read_list(cve, "configurations")
            for node in read_list(configuration, "nodes")
            for entry in read_list(node, "cpeMatch")
        ]
        for entry in entries:
            keys = criteria_keys(entry) if isinstance(entry, dict) else frozenset()
            if not keys:
                unreadable += 1
            elif entry.get("vulnerable") is True:
                vulnerable |= keys
            elif entry.get("vulnerable") is False:
                not_vulnerable |= keys
            else:
                unflagged_keys.append(keys)

        kept_unflagged = [
            keys for keys in unflagged_keys if keys.isdisjoint(not_vulnerable)
        ]
        return cls(
            vulnerable=frozenset(vulnerable.union(*kept_unflagged)),
            not_vulnerable=frozenset(not_vulnerable),
            unflagged=len(kept_unflagged),
            unreadable=unreadable,
        )
