"""Plan the merges and splits needed before RST objects are imported.

OpenCTI identifies intrusion sets, malware, tools and campaigns by name and
aliases. When the names known by OpenCTI and the names published by RST Cloud
disagree, a plain import gives a wrong result:

- Merge: OpenCTI has "A" and "B", RST says "B" is an alias of "A". OpenCTI
  drops the alias and keeps the duplicate.
- Split: OpenCTI has "X" with alias "Y", RST says "Y" is another threat.
  OpenCTI writes "Y" over "X".

This module only compares names. It has no network call and no side effect.
"""

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from rst_threat_library_client.models import RstThreatObject


def normalize(value: str) -> str:
    """Return the form used to compare two names."""
    return value.strip().casefold()


def names_of(item: "RstThreatObject | OpenCTIEntity") -> dict[str, str]:
    """Return the name and aliases of an object, by normalized form."""
    return {normalize(n): n for n in (*(item.aliases or []), item.name) if n.strip()}


@dataclass(frozen=True)
class OpenCTIEntity:
    """An entity already stored in OpenCTI."""

    id: str
    name: str
    aliases: tuple[str, ...] = ()
    confidence_level: int = 0
    labels: frozenset[str] = frozenset()
    author_id: str | None = None


@dataclass(frozen=True)
class AliasRemoval:
    """Remove from an entity the aliases that belong to other threats.

    ``new_name`` is set when the name of the entity belongs to another threat too.
    """

    entity: OpenCTIEntity
    aliases: tuple[str, ...]
    names: frozenset[str]  # RST objects to import after the removal.
    new_name: str | None = None


@dataclass(frozen=True)
class Merge:
    """Merge duplicates into one entity."""

    target: OpenCTIEntity
    sources: tuple[OpenCTIEntity, ...]
    names: frozenset[str]  # RST object to import after the merge.


@dataclass
class Resolution:
    """Operations that depend on each other, sent in one ordered bundle."""

    removals: list[AliasRemoval] = field(default_factory=list)
    merges: list[Merge] = field(default_factory=list)
    names: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class Policy:
    """What the connector is allowed to merge or split."""

    max_confidence: int
    exclude_labels: frozenset[str] = frozenset()
    allowed_authors: frozenset[str] = frozenset()

    def refusal(self, entity: OpenCTIEntity) -> str | None:
        """Return why the entity must not be changed, or None if it can be."""
        labels = {normalize(label) for label in entity.labels}
        if labels & {normalize(label) for label in self.exclude_labels}:
            return "excluded label"
        if self.allowed_authors and entity.author_id not in self.allowed_authors:
            return "author not allowed"
        if entity.confidence_level > self.max_confidence:
            return "higher confidence than the connector user"
        return None


@dataclass
class Plan:
    """Result of the comparison for one object type.

    Attributes:
        removals: Aliases to remove, applied first.
        merges: Duplicates to merge, applied second.
        held_back: Names of the RST objects that must not be imported, because
            OpenCTI would write them over a protected entity.
        outranked: By RST object, the entities it updates that have a lower
            confidence than the connector user.
        skipped: Refused changes, as ``(entity name, reason)``.
    """

    removals: list[AliasRemoval] = field(default_factory=list)
    merges: list[Merge] = field(default_factory=list)
    held_back: set[str] = field(default_factory=set)
    outranked: dict[str, list[OpenCTIEntity]] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    def resolutions(self) -> list[Resolution]:
        """Group the operations that share an RST object."""
        groups: list[Resolution] = []
        for operation in (*self.removals, *self.merges):
            linked = [g for g in groups if g.names & operation.names]
            group = Resolution(names=set(operation.names))
            for other in linked:
                group.removals += other.removals
                group.merges += other.merges
                group.names |= other.names
                groups.remove(other)
            if isinstance(operation, AliasRemoval):
                group.removals.append(operation)
            else:
                group.merges.append(operation)
            groups.append(group)
        return groups


def needs_catalogue(
    changed: Iterable[RstThreatObject], entities: Sequence[OpenCTIEntity]
) -> bool:
    """Tell if the changed objects may need a merge or a split.

    There is nothing to do when each object matches no entity, or only the
    entity of the same name. Then the whole catalogue is not needed.
    """
    holders: dict[str, set[str]] = defaultdict(set)
    names = {entity.id: normalize(entity.name) for entity in entities}
    for entity in entities:
        for key in names_of(entity):
            holders[key].add(entity.id)
    for item in changed:
        matches = {eid for key in names_of(item) for eid in holders.get(key, ())}
        if len(matches) > 1 or any(
            names[eid] != normalize(item.name) for eid in matches
        ):
            return True
    return False


def build_plan(
    catalogue: Iterable[RstThreatObject],
    entities: Sequence[OpenCTIEntity],
    policy: Policy,
) -> Plan:
    """Compare the RST catalogue with OpenCTI entities of the same type.

    A name counts only if exactly one RST object claims it. ``catalogue`` must
    therefore be the whole catalogue of the type, not only the changed objects.

    Args:
        catalogue: All the RST objects of the type.
        entities: OpenCTI entities that share a name with the catalogue. A missing
            one could make the plan give its name to another entity.
        policy: Entities that must not be changed.

    Returns:
        The operations to apply and the RST objects they involve.
    """
    owners = _unique_owners(catalogue)
    plan = Plan()
    candidates: dict[str, list[OpenCTIEntity]] = defaultdict(list)

    unique = {e.id: e for e in entities}.values()
    used_names = {normalize(entity.name) for entity in unique}

    for entity in unique:
        name_owner = owners.get(normalize(entity.name))
        keeper = _keeper(entity, owners, used_names)
        foreign = {
            key: (alias, owners[key])
            for key, alias in names_of(entity).items()
            if key in owners and owners[key] != keeper
        }
        if keeper and not policy.refusal(entity):
            if entity.confidence_level < policy.max_confidence:
                plan.outranked.setdefault(keeper, []).append(entity)
        if not foreign:
            if keeper:
                candidates[keeper].append(entity)
            continue

        split_off = {owner for _, owner in foreign.values()}
        if reason := policy.refusal(entity):
            plan.skipped.append((entity.name, reason))
            plan.held_back |= split_off
            continue
        new_name = keeper if name_owner and name_owner != keeper else None
        if new_name:
            used_names.add(normalize(new_name))
        plan.removals.append(
            AliasRemoval(
                entity,
                tuple(sorted(alias for alias, _ in foreign.values())),
                frozenset(split_off | ({keeper} if keeper else set())),
                new_name=new_name,
            )
        )

    for name, group in candidates.items():
        if len(group) > 1:
            _plan_merge(plan, name, group, policy)
    merged = {source.id for merge in plan.merges for source in merge.sources}
    plan.outranked = {
        name: kept
        for name, group in plan.outranked.items()
        if name not in plan.held_back
        and (kept := [entity for entity in group if entity.id not in merged])
    }
    return plan


def _keeper(
    entity: OpenCTIEntity, owners: dict[str, str], used_names: set[str]
) -> str | None:
    """Return the RST object that an entity stands for, or None if it is unclear.

    It is the owner of the entity name. But another source may have renamed the
    entity through a shared alias. Its relationships are then about the threat
    that owns most of the names, so this threat keeps the entity.
    """
    keys = names_of(entity)
    claims = Counter(owners[key] for key in keys if key in owners)
    if not claims:
        return None
    name_owner = owners.get(normalize(entity.name))
    if len(claims) == 1:
        return next(iter(claims))
    main, count = claims.most_common(1)[0]
    if name_owner is None:
        return main if count * 2 > len(keys) else None
    # The name is a strong evidence. A clear majority is needed to overrule it, and
    # the new name must be free.
    if count * 3 >= len(keys) * 2 and normalize(main) not in used_names:
        return main
    return name_owner


def _unique_owners(catalogue: Iterable[RstThreatObject]) -> dict[str, str]:
    """Map each name to the only RST object that claims it.

    The name of an object wins over the alias of another one.
    """
    by_name: dict[str, set[str]] = defaultdict(set)
    by_alias: dict[str, set[str]] = defaultdict(set)
    for item in catalogue:
        for key in names_of(item):
            index = by_name if key == normalize(item.name) else by_alias
            index[key].add(item.name)
    return {
        key: next(iter(claims))
        for key, claims in {**by_alias, **by_name}.items()
        if len(claims) == 1
    }


def _plan_merge(
    plan: Plan, name: str, group: list[OpenCTIEntity], policy: Policy
) -> None:
    """Add to the plan the merge of the entities that are the same RST object."""
    target = max(
        group,
        key=lambda e: (
            normalize(e.name) == normalize(name),
            e.confidence_level,
            len(e.aliases),
            e.id,
        ),
    )
    if reason := policy.refusal(target):
        plan.skipped.append((target.name, reason))
        return
    sources = []
    for entity in group:
        if entity.id == target.id:
            continue
        if reason := policy.refusal(entity):
            plan.skipped.append((entity.name, reason))
        else:
            sources.append(entity)
    if sources:
        plan.merges.append(Merge(target, tuple(sources), frozenset({name})))
