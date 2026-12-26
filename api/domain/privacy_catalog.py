"""#34 — the DPIA / TIA question catalogue.

Code, not data: a DPIA snapshots each question's wording into `dpia_answers.question_text` when it
is created, so editing this file never changes what an already signed-off DPIA was signed against.
Keys are stable identifiers (`section.slug`); never reuse a key for a different question.

Screening follows the EDPB/WP29 guidelines (WP248 rev.01): nine criteria, and a DPIA is likely
required when two or more apply. The DPDP indicators are India's: processing children's data
(s.9), being a Significant Data Fiduciary (s.10, which must run periodic DPIAs), and transfers out
of India (s.16). Any one DPDP indicator makes the suggestion REQUIRED. The suggestion is advice to
the user, not legal advice; the user decides.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Question:
    key: str
    section: str
    text: str
    group: str = ""   # screening only: "edpb" or "dpdp"


SECTION_LABELS = {
    "screening": "Screening",
    "necessity": "Necessity and proportionality",
    "risks": "Risks to individuals",
    "measures": "Measures",
    "transfer": "Transfer impact",
}

SCREENING: tuple[Question, ...] = (
    Question("screening.evaluation_scoring", "screening",
             "Does the processing evaluate or score people (profiling, predicting behaviour, credit or risk scoring)?", "edpb"),
    Question("screening.automated_decisions", "screening",
             "Are automated decisions made that have legal or similarly significant effects on people?", "edpb"),
    Question("screening.systematic_monitoring", "screening",
             "Does it systematically monitor people (including publicly accessible areas or online behaviour)?", "edpb"),
    Question("screening.sensitive_data", "screening",
             "Does it involve special-category, sensitive or highly personal data (health, biometrics, financial, government IDs)?", "edpb"),
    Question("screening.large_scale", "screening",
             "Is the data processed on a large scale (many people, much data, long duration or wide geography)?", "edpb"),
    Question("screening.matching_datasets", "screening",
             "Are datasets matched or combined in ways people would not reasonably expect?", "edpb"),
    Question("screening.vulnerable_subjects", "screening",
             "Does it concern vulnerable people (children, employees, patients, the elderly)?", "edpb"),
    Question("screening.innovative_technology", "screening",
             "Does it use innovative technology or a new organisational solution (e.g. AI, IoT, biometrics)?", "edpb"),
    Question("screening.blocks_rights", "screening",
             "Could it prevent people from exercising a right or using a service or contract?", "edpb"),
    Question("screening.dpdp_children", "screening",
             "DPDP: does it process personal data of children (under 18) or persons with disability with a lawful guardian (s.9)?", "dpdp"),
    Question("screening.dpdp_sdf", "screening",
             "DPDP: is the organisation a Significant Data Fiduciary, or likely to be notified as one (s.10)?", "dpdp"),
    Question("screening.dpdp_transfer", "screening",
             "DPDP: is personal data transferred or made accessible outside India (s.16)?", "dpdp"),
)

NECESSITY: tuple[Question, ...] = (
    Question("necessity.lawful_basis", "necessity",
             "What is the lawful basis (GDPR Art. 6/9) or ground (DPDP s.4–7) for each purpose, and why does it fit?"),
    Question("necessity.purpose_specific", "necessity",
             "Are the purposes specific, explicit and legitimate, and is the processing necessary for them?"),
    Question("necessity.data_minimisation", "necessity",
             "Is only the data that is needed collected (data minimisation)? What was left out?"),
    Question("necessity.retention", "necessity",
             "How long is the data kept, and how is it erased at the end of that period?"),
    Question("necessity.transparency", "necessity",
             "How are people told about the processing (notice, consent request, privacy policy)?"),
    Question("necessity.rights", "necessity",
             "How can people exercise their rights (access, correction, erasure, objection, grievance, nomination)?"),
)

RISKS: tuple[Question, ...] = (
    Question("risks.illegitimate_access", "risks",
             "Illegitimate access to the data: what could happen to people, how likely and how severe?"),
    Question("risks.unwanted_change", "risks",
             "Unwanted modification of the data: what could happen to people, how likely and how severe?"),
    Question("risks.disappearance", "risks",
             "Loss or disappearance of the data: what could happen to people, how likely and how severe?"),
    Question("risks.rights_freedoms", "risks",
             "Other impacts on people's rights and freedoms (discrimination, loss of control, chilling effect)?"),
)

MEASURES: tuple[Question, ...] = (
    Question("measures.technical", "measures",
             "Technical measures (encryption, access control, logging, pseudonymisation, backups)?"),
    Question("measures.organisational", "measures",
             "Organisational measures (policies, training, need-to-know, incident response)?"),
    Question("measures.processors", "measures",
             "Processors and recipients: are contracts or DPAs in place, and are they assessed?"),
    Question("measures.residual_acceptance", "measures",
             "After these measures, is the residual risk acceptable? If not, is prior consultation needed (GDPR Art. 36)?"),
)

TRANSFER: tuple[Question, ...] = (
    Question("transfer.destinations", "transfer",
             "Which countries receive the data, and who (importer, sub-processors) has access there?"),
    Question("transfer.mechanism", "transfer",
             "What transfer mechanism is relied on (adequacy, SCCs, BCRs, Art. 49 derogation, DPDP permitted country)?"),
    Question("transfer.destination_law", "transfer",
             "Do laws or practices in the destination undermine the safeguards (e.g. government access)?"),
    Question("transfer.supplementary", "transfer",
             "What supplementary measures (technical, contractual, organisational) close any gap?"),
)

BY_KIND: dict[str, tuple[Question, ...]] = {
    "DPIA": SCREENING + NECESSITY + RISKS + MEASURES,
    "TIA": SCREENING + TRANSFER + MEASURES,
}

_BY_KEY = {q.key: q for qs in BY_KIND.values() for q in qs}


def questions(kind: str) -> tuple[Question, ...]:
    return BY_KIND[kind]


def get(key: str) -> Question | None:
    return _BY_KEY.get(key)


def suggest_screening(answers: dict[str, str | None]) -> dict:
    """`answers` maps question_key -> answer_choice. REQUIRED when two or more EDPB criteria or
    any DPDP indicator is YES; NOT_REQUIRED only when every screening question has a firm answer
    (YES / NO / NA) and neither threshold is met; UNDETERMINED otherwise."""
    edpb_yes = [q.key for q in SCREENING if q.group == "edpb" and answers.get(q.key) == "YES"]
    dpdp_yes = [q.key for q in SCREENING if q.group == "dpdp" and answers.get(q.key) == "YES"]
    if len(edpb_yes) >= 2 or dpdp_yes:
        result = "REQUIRED"
    elif all(answers.get(q.key) in ("YES", "NO", "NA") for q in SCREENING):
        result = "NOT_REQUIRED"
    else:
        result = "UNDETERMINED"
    return {"result": result, "edpb_criteria_met": len(edpb_yes), "dpdp_indicators_met": len(dpdp_yes),
            "edpb_keys": edpb_yes, "dpdp_keys": dpdp_yes}
