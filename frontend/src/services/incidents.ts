import { invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type {
  CasePatch,
  CaseDetail,
  CaseSummary,
  EvidenceItem,
  EvidencePatch,
  ExportFormat,
  ExportReceipt,
  ImportEvidenceInput,
  IncidentCase,
  NewCase,
  NewEvidence,
  NewRelation,
  NewTimelineEntry,
  Relation,
  TimelineEntry,
  TimelinePatch,
} from '../types/incidents';
import { KatiaCommandError } from './tauri';

/**
 * Typed map of the incident commands. Argument keys match the Rust parameter names
 * (snake_case). `services/tauri.ts` is shared; these entries live here so the module
 * stays self-contained.
 */
interface IncidentCommandMap {
  incident_list_cases: { args: undefined; result: CaseSummary[] };
  incident_create_case: { args: { input: NewCase }; result: IncidentCase };
  incident_get_case: { args: { case_id: string }; result: CaseDetail };
  incident_update_case: { args: { case_id: string; patch: CasePatch }; result: IncidentCase };
  incident_add_manual_evidence: {
    args: { case_id: string; input: NewEvidence };
    result: EvidenceItem;
  };
  incident_import_evidence: {
    args: { case_id: string; grant_token: string; input: ImportEvidenceInput };
    result: EvidenceItem;
  };
  incident_update_evidence: {
    args: { case_id: string; evidence_id: string; patch: EvidencePatch };
    result: EvidenceItem;
  };
  incident_remove_evidence: {
    args: { case_id: string; evidence_id: string; reason: string };
    result: void;
  };
  incident_add_timeline_entry: {
    args: { case_id: string; input: NewTimelineEntry };
    result: TimelineEntry;
  };
  incident_update_timeline_entry: {
    args: { case_id: string; entry_id: string; patch: TimelinePatch };
    result: TimelineEntry;
  };
  incident_remove_timeline_entry: {
    args: { case_id: string; entry_id: string; reason: string };
    result: void;
  };
  incident_add_relation: { args: { case_id: string; input: NewRelation }; result: Relation };
  incident_remove_relation: {
    args: { case_id: string; relation_id: string; reason: string };
    result: void;
  };
  incident_export: {
    args: { case_id: string; format: ExportFormat };
    result: ExportReceipt | null;
  };
}

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function call<K extends keyof IncidentCommandMap>(
  name: K,
  args?: IncidentCommandMap[K]['args'],
): Promise<IncidentCommandMap[K]['result']> {
  try {
    return await invoke<IncidentCommandMap[K]['result']>(
      name,
      args as Record<string, unknown> | undefined,
    );
  } catch (error: unknown) {
    if (isErrorPayload(error)) {
      throw new KatiaCommandError(error);
    }
    throw new KatiaCommandError({ code: 'unknown', message: 'Error desconocido del backend' });
  }
}

/** Query keys. Every mutation invalidates `incidentKeys.all`. */
export const incidentKeys = {
  all: ['incidents'] as const,
  cases: ['incidents', 'cases'] as const,
  detail: (caseId: string) => ['incidents', 'case', caseId] as const,
};

export const incidentsApi = {
  listCases: () => call('incident_list_cases'),
  createCase: (input: NewCase) => call('incident_create_case', { input }),
  getCase: (caseId: string) => call('incident_get_case', { case_id: caseId }),
  updateCase: (caseId: string, patch: CasePatch) =>
    call('incident_update_case', { case_id: caseId, patch }),
  addManualEvidence: (caseId: string, input: NewEvidence) =>
    call('incident_add_manual_evidence', { case_id: caseId, input }),
  importEvidence: (caseId: string, grantToken: string, input: ImportEvidenceInput) =>
    call('incident_import_evidence', { case_id: caseId, grant_token: grantToken, input }),
  updateEvidence: (caseId: string, evidenceId: string, patch: EvidencePatch) =>
    call('incident_update_evidence', { case_id: caseId, evidence_id: evidenceId, patch }),
  removeEvidence: (caseId: string, evidenceId: string, reason: string) =>
    call('incident_remove_evidence', { case_id: caseId, evidence_id: evidenceId, reason }),
  addTimelineEntry: (caseId: string, input: NewTimelineEntry) =>
    call('incident_add_timeline_entry', { case_id: caseId, input }),
  updateTimelineEntry: (caseId: string, entryId: string, patch: TimelinePatch) =>
    call('incident_update_timeline_entry', { case_id: caseId, entry_id: entryId, patch }),
  removeTimelineEntry: (caseId: string, entryId: string, reason: string) =>
    call('incident_remove_timeline_entry', { case_id: caseId, entry_id: entryId, reason }),
  addRelation: (caseId: string, input: NewRelation) =>
    call('incident_add_relation', { case_id: caseId, input }),
  removeRelation: (caseId: string, relationId: string, reason: string) =>
    call('incident_remove_relation', { case_id: caseId, relation_id: relationId, reason }),
  exportCase: (caseId: string, format: ExportFormat) =>
    call('incident_export', { case_id: caseId, format }),
};
