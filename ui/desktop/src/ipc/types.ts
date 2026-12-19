export type TrayState =
  | "disconnected"
  | "protected"
  | "triage_active"
  | "action_required";

export type WindowMode = "visible" | "hidden_to_tray";

export interface AlertRecord {
  id: number;
  event_id: string;
  timestamp_utc: string;
  rule_id: string;
  severity: string;
  pid: number | null;
  image_name: string | null;
  summary: string;
  action_taken: string;
  learning_mode: boolean;
  fast_path_override: boolean;
}

export interface IncidentRecord {
  alert: AlertRecord;
  risk_score: number;
  tier2_verdict: string | null;
  tier2_summary: string | null;
  suspended: boolean;
  firewall_rule: string | null;
  quarantine_id: number | null;
}

export interface QuarantineRecord {
  id: number;
  original_path: string;
  vault_path: string;
  sha256: string;
  quarantined_at_utc: string;
  restored: boolean;
}

export interface ModelStatus {
  offline: boolean;
  cloud_calls: boolean;
  tier1_model: string;
  tier1_loaded: boolean;
  tier2_model: string;
  tier2_loaded: boolean;
  models_dir: string;
}

export interface DesktopSnapshot {
  product: string;
  ui_binary: string;
  service_name: string;
  pipe_name: string;
  vault_dir: string;
  connected: boolean;
  learning_mode: boolean;
  learning_remaining_secs: number;
  alert_count: number;
  tray_state: TrayState;
  protection_label: string;
  window_mode: WindowMode;
  ram_budget_mb: number;
  incidents: IncidentRecord[];
  quarantine: QuarantineRecord[];
  model: ModelStatus;
}

export interface RollbackResult {
  detail: string;
  snapshot: DesktopSnapshot;
}
