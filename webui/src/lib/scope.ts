/** #86: the ISMS scope & SoA profile API (api/routers/scope.py), typed. */

export type Option = { value: string; label: string };
export type QuestionKind = "single" | "multi" | "bool" | "int" | "text";
export type Question = { key: string; kind: QuestionKind; label: string; help: string; options: Option[] };
export type Section = { key: string; label: string; help: string; questions: Question[] };
export type Catalog = {
  sections: Section[];
  premise_kinds: string[];
  facts: { key: string; label: string; questions: string[] }[];
};

export type AnswerValue = string | string[] | boolean | number;
export type Answers = Record<string, AnswerValue>;

export type Premise = {
  id?: string | null;
  name: string;
  city: string | null;
  country: string | null;
  kind: string;
  headcount: number | null;
  in_isms_scope: boolean;
  it_operations: boolean;
  exclusion_reason: string | null;
};

export type ProfileStatus = "NOT_STARTED" | "DRAFT" | "CONFIRMED";
export type Profile = {
  id: string;
  status: ProfileStatus;
  answers: Answers;
  scope_statement: string | null;
  exclusions_note: string | null;
  skipped_at: string | null;
  confirmed_at: string | null;
  confirmed_by: string | null;
  preset_key: string | null;
  updated_at: string;
  updated_by: string | null;
  premises: Premise[];
  facts: { key: string; label: string }[];
  known_facts: string[];
  unanswered: string[];
  revision_no: number | null;
  revised_at: string | null;
  premises_in_scope: number;
  premises_total: number;
  changed?: boolean;
};

export type Condition = { any?: string[]; all?: string[]; none?: string[] };
export type Rule = {
  id: string;
  target_kind: "CLAUSE" | "CONTROL";
  framework_code: string | null;
  target_ref: string;
  condition: Condition;
  description: string;
  na_justification: string;
  enabled: boolean;
  source: "BUILTIN" | "CUSTOM";
  builtin_key: string | null;
  verdict: "HOLDS" | "FAILS" | "NEEDS_ANSWER" | null;
};

export type Group = "conflict" | "not_applicable" | "applicable" | "unchanged";
export type ProposalItem = {
  id: string;
  target_kind: "CLAUSE" | "CONTROL";
  clause_id: string | null;
  control_id: string | null;
  ref: string;
  title: string;
  proposed_applicable: boolean;
  proposed_justification: string | null;
  current_applicable: boolean;
  current_justification: string | null;
  current_set_by_human: boolean;
  decision: "PENDING" | "ACCEPTED" | "REJECTED";
  group: Group;
};
export type NeedsAnswer = { target_kind: "CLAUSE" | "CONTROL"; ref: string; title: string; questions: string[] };
export type ProposalSummary = Record<Group, number> & {
  total: number; needs_answers: number; clauses: number; controls: number;
  needs?: NeedsAnswer[];
  applied?: { clauses: number; controls: number; skipped_changed_since: number; blocked_human_decision?: number };
};
export type Proposal = {
  id: string;
  status: "OPEN" | "APPLIED" | "DISCARDED";
  soa_id: string;
  framework: { id: string; code: string; name: string } | null;
  profile_revision_no: number | null;
  profile_changed_since: boolean;
  summary: ProposalSummary;
  created_at: string;
  applied_at: string | null;
  items: ProposalItem[];
};
export type ProposalRow = {
  id: string; status: Proposal["status"]; summary: ProposalSummary; created_at: string;
  applied_at: string | null; framework_id: string; framework_code: string; framework_name: string;
};
export type ScopeFramework = { id: string; code: string; name: string; version: string | null; open_proposal_id: string | null };

export type PresetSummary = {
  id: string; source: "BUILTIN" | "CUSTOM"; name: string; description: string | null;
  sector: string | null; premises: number; rules_overridden: boolean;
};

export type RevisionRow = {
  revision_no: number; created_at: string; changed_by: string | null; change_note: string | null;
  status: ProfileStatus; answers_changed: number; premises_changed: number;
  facts_added: string[]; facts_removed: string[];
};
export type RevisionDetail = {
  revision_no: number; created_at: string; changed_by: string | null; change_note: string | null;
  status: ProfileStatus; answers: Answers; premises: Premise[]; facts: string[];
  scope_statement: string | null; exclusions_note: string | null;
  diff: {
    answers: { key: string; label: string; before: AnswerValue | null; after: AnswerValue | null }[];
    premises_added: string[]; premises_removed: string[]; premises_changed: string[];
    facts_added: string[]; facts_removed: string[]; statement_changed: boolean;
    status_before: ProfileStatus | null; status_after: ProfileStatus;
  };
};

/** What the SoA page receives as `scope_profile` (api/domain/scope_rules.soa_scope). */
export type SoaScope = {
  status: ProfileStatus; confirmed_at: string | null; scope_statement: string | null;
  exclusions_note: string | null; revision_no: number; revised_at: string;
  premises_in_scope: Premise[]; premises_excluded: Premise[]; open_proposal_id: string | null;
};

export const PREMISE_KIND_LABEL: Record<string, string> = {
  OFFICE: "Office", PLANT: "Plant", DATA_CENTRE: "Data centre", WAREHOUSE: "Warehouse",
  BRANCH: "Branch", REMOTE_HUB: "Remote hub", OTHER: "Other",
};

export const STATUS_LABEL: Record<ProfileStatus, string> = {
  NOT_STARTED: "Not started", DRAFT: "Draft profile", CONFIRMED: "Confirmed",
};

export const GROUP_LABEL: Record<Group, string> = {
  conflict: "Decided by a person: not changed by a proposal",
  not_applicable: "Proposed not applicable",
  applicable: "Proposed applicable",
  unchanged: "Already as proposed",
};

/** The body PUT /scope/profile takes: no ids the server did not hand out, nothing derived. */
export function profileBody(p: {
  answers: Answers; premises: Premise[]; scope_statement: string | null; exclusions_note: string | null;
}, change_note?: string) {
  return {
    answers: p.answers,
    premises: p.premises.map((x) => ({
      ...(x.id ? { id: x.id } : {}), name: x.name, city: x.city || null, country: x.country || null,
      kind: x.kind, headcount: x.headcount, in_isms_scope: x.in_isms_scope,
      it_operations: x.it_operations, exclusion_reason: x.in_isms_scope ? null : x.exclusion_reason,
    })),
    scope_statement: p.scope_statement || null,
    exclusions_note: p.exclusions_note || null,
    ...(change_note ? { change_note } : {}),
  };
}

export const emptyPremise = (): Premise => ({
  name: "", city: null, country: "IN", kind: "OFFICE", headcount: null,
  in_isms_scope: true, it_operations: false, exclusion_reason: null,
});

/** "A.8.25" for a clause, "AS 1.a" for a control, with a label that says which notion it is. */
export const targetKindLabel = (k: "CLAUSE" | "CONTROL") => (k === "CLAUSE" ? "SoA clause" : "Control");
