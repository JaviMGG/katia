import type {
  FeedFormat,
  FeedSummary,
  ImportReport,
  SourceConfigInput,
  SourceInfo,
} from '../types/integrations';

// Argument keys are camelCase (Tauri maps Rust snake_case parameters to camelCase).
declare module './tauri' {
  interface CommandMap {
    integrations_list_sources: { args: undefined; result: SourceInfo[] };
    integrations_configure_source: {
      args: { id: string; config: SourceConfigInput };
      result: SourceInfo;
    };
    integrations_set_api_key: { args: { id: string; apiKey: string }; result: SourceInfo };
    integrations_delete_api_key: { args: { id: string }; result: SourceInfo };
    integrations_test_source: { args: { id: string }; result: SourceInfo };
    integrations_list_local_feeds: { args: undefined; result: FeedSummary[] };
    integrations_import_local_feed: {
      args: { token: string; format: FeedFormat };
      result: ImportReport;
    };
    integrations_delete_local_feed: { args: { feedName: string }; result: number };
  }
}
