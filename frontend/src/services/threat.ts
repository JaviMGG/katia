import type { AnalysisResult } from '../types/result';
import type {
  Classification,
  ExportFormat,
  IndicatorDetail,
  IndicatorInfo,
  RecentLookup,
  RelationKind,
} from '../types/threat';

// Argument keys are camelCase: Tauri maps snake_case Rust parameters to camelCase in JavaScript.
declare module './tauri' {
  interface CommandMap {
    threat_classify: { args: { value: string }; result: IndicatorInfo };
    threat_lookup: { args: { value: string; confirmed?: boolean }; result: AnalysisResult };
    threat_recent_lookups: { args: { limit?: number } | undefined; result: RecentLookup[] };
    threat_get_indicator: { args: { value: string }; result: IndicatorDetail };
    threat_set_classification: {
      args: { value: string; classification: Classification };
      result: IndicatorDetail;
    };
    threat_add_note: { args: { value: string; body: string }; result: IndicatorDetail };
    threat_delete_note: { args: { noteId: string }; result: void };
    threat_add_relation: {
      args: {
        sourceValue: string;
        targetValue: string;
        relationKind: RelationKind;
        note?: string | null;
      };
      result: IndicatorDetail;
    };
    threat_delete_relation: { args: { relationId: string }; result: void };
    threat_export_result: {
      args: { format: ExportFormat; result: AnalysisResult };
      result: string;
    };
    threat_export_indicator: { args: { value: string; format: ExportFormat }; result: string };
  }
}
