export type TrayState =
  | "disconnected"
  | "scoring_unavailable"
  | "awaiting_score"
  | "score_failed"
  | "score_succeeded"
  | "triage_active"
  | "action_required";

export type WindowMode = "visible" | "hidden_to_tray";

export type ContainmentActionKind =
  | "log_only"
  | "prompt_user"
  | "suspend_process_tree"
  | "block_outbound_ip"
  | "quarantine_file";

export type ContainmentLedgerStatus = "active" | "rolled_back";

export interface AlertRecord {
  id: number;
  event_id: string;
  timestamp_utc: string;
  rule_id: string;
  severity: string;
  pid: number | null;
  image_name: string | null;
  lineage?: string[];
  summary: string;
  action_taken: string;
  learning_mode: boolean;
  fast_path_override: boolean;
  tier1?: { value: number; source: "onnx" | "heuristic" | "error_fallback" | "file_model" | "other" };
}

export interface IncidentRecord {
  alert: AlertRecord;
  risk_score: number | null;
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

export interface ContainmentLedgerRecord {
  action_id: string;
  alert_id: number | null;
  event_id: string;
  action_kind: ContainmentActionKind;
  target_pid: number | null;
  target_ip: string | null;
  target_path: string | null;
  vault_id: string | null;
  firewall_rule: string | null;
  timestamp_utc: string;
  status: ContainmentLedgerStatus;
  rollback_at_utc: string | null;
  rollback_error: string | null;
  rollback_handle: string;
}

export interface IpcRollbackError {
  action_id: string | null;
  code: string;
  message: string;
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

export interface ScoringHealth {
  heuristic_reason?: "heuristic_only" | "model_missing" | "model_unavailable" | "unknown" | null;
  backend: "onnx" | "heuristic" | "unknown";
  evaluations: number;
  scoring_failures: number;
  last_score_failed: boolean | null;
}

export interface DesktopSnapshot {
  review_health?: {
    state: "off" | "waiting" | "reviewing" | "stopped" | "unknown";
    queued: number;
    admission_drops: number;
    outcomes?: {
      published: number;
      expired: number;
      unavailable: number;
      rejected: number;
      backpressure: number;
    } | null;
  } | null;
  scoring_health?: ScoringHealth | null;
  product: string;
  ui_binary: string;
  service_name: string;
  pipe_name: string;
  vault_dir: string;
  connected: boolean;
  assessments_hidden?: boolean;
  learning_mode: boolean;
  learning_remaining_secs: number;
  alert_count: number;
  tray_state: TrayState;
  protection_label: string;
  window_mode: WindowMode;
  ram_budget_mb: number;
  incidents: IncidentRecord[];
  quarantine: QuarantineRecord[];
  containment_actions: ContainmentLedgerRecord[];
  model: ModelStatus;
}

export interface RollbackResult {
  detail: string;
  action: ContainmentLedgerRecord;
  snapshot: DesktopSnapshot;
}

export interface AlertTree {
  nodes: { image_name: string; parent: number | null }[];
  partial: boolean;
}

export type ChatAction = "status" | "download" | "stop_download" | "remove" | "ask" | "stop_answer";

export interface ChatStatus {
  phase: "unsupported" | "missing" | "downloading" | "checking" | "ready";
  done_bytes: number;
  total_bytes: number;
  problem: "download" | "damaged" | "disk" | "answer" | null;
  answer: { id: number; text: string; running: boolean };
}
