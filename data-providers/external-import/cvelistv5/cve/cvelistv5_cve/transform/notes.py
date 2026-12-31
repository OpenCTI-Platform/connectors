"""One note per workaround, solution, exploit and configuration (cve_processor.py:275)."""

from shared.transformer import Criticality, StixObjectCreator
from stix2.v21 import Note

from cvelistv5_cve.models import CveRecord
from cvelistv5_cve.transform.base import UNLINKED_REF, is_imported, note_abstract, note_sections, record_dates


class NotesCreator(StixObjectCreator[CveRecord, Note]):
    """The notes reference a placeholder until ``link_notes_to_vulnerability``
    points them at the vulnerability."""

    criticality = Criticality.COMPULSORY

    def transform(self, item: CveRecord) -> list[Note]:
        if not is_imported(item):
            return []
        return [
            Note(
                abstract=note_abstract(item, label),
                content=content,
                object_refs=[UNLINKED_REF],
                labels=[label],
                **record_dates(item),
            )
            for label, content in note_sections(item)
        ]
