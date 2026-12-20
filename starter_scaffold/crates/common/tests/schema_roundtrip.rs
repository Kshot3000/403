//! Serialization / deserialization tests against the locked JSON schemas.

use chrono::{TimeZone, Utc};
use common::{
    ContainmentAction, EventType, IntegrityLevel, MitreTactic, NetworkDetail, NetworkProtocol,
    ProcessInfo, ScriptDetail, TelemetryEvent, Tier1FeatureVector, Tier2TriageVerdict,
    VerdictLevel, WindowMetrics60s, TIER1_FEATURE_COUNT,
};
use jsonschema::draft202012;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

fn schema_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../schemas")
        .join(name)
}

fn load_schema(name: &str) -> Value {
    let raw = fs::read_to_string(schema_path(name)).unwrap_or_else(|err| {
        panic!("failed to read schema {name}: {err}");
    });
    serde_json::from_str(&raw).unwrap_or_else(|err| panic!("invalid schema JSON {name}: {err}"))
}

fn validator_for(name: &str) -> jsonschema::Validator {
    let schema = load_schema(name);
    draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap_or_else(|err| panic!("failed to compile schema {name}: {err}"))
}

fn assert_valid(schema_name: &str, instance: &Value) {
    let validator = validator_for(schema_name);
    if let Err(errors) = validator.validate(instance) {
        panic!("{schema_name} rejected instance {instance}: {errors}");
    }
}

fn sample_process() -> ProcessInfo {
    ProcessInfo {
        pid: 4242,
        ppid: 1024,
        image_name: "powershell.exe".to_string(),
        image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
        command_line: Some("powershell.exe -NoP -W Hidden -Enc SQBFAFgA".to_string()),
        sha256: Some("a".repeat(64)),
        is_signed: true,
        signer_name: Some("Microsoft Windows".to_string()),
        integrity_level: Some(IntegrityLevel::Medium),
        lineage: vec![
            "explorer.exe".to_string(),
            "cmd.exe".to_string(),
            "powershell.exe".to_string(),
        ],
    }
}

fn sample_event() -> TelemetryEvent {
    TelemetryEvent {
        event_id: Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
        timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 19, 3, 44, 0).unwrap(),
        event_type: EventType::ProcessStart,
        process: sample_process(),
        metrics_window_60s: Some(WindowMetrics60s {
            child_processes_spawned: 1,
            files_modified_count: 4,
            files_renamed_count: 0,
            avg_written_file_entropy: 3.5,
            unique_external_ips: 1,
            outbound_bytes_total: 1280,
        }),
        network_detail: Some(NetworkDetail {
            remote_ip: Some("203.0.113.10".to_string()),
            remote_port: Some(443),
            protocol: Some(NetworkProtocol::TCP),
            dns_domain: Some("example.test".to_string()),
        }),
        script_detail: Some(ScriptDetail {
            script_snippet_truncated: Some("Write-Output 'ok'".to_string()),
            obfuscation_score: Some(0.12),
        }),
    }
}

#[test]
fn telemetry_event_serializes_to_schema() {
    let event = sample_event();
    let value = serde_json::to_value(&event).expect("serialize TelemetryEvent");
    assert_valid("telemetry_event.schema.json", &value);

    let decoded: TelemetryEvent =
        serde_json::from_value(value).expect("deserialize TelemetryEvent");
    assert_eq!(decoded, event);
}

#[test]
fn telemetry_event_accepts_required_fields_only() {
    let minimal = json!({
        "event_id": "550e8400-e29b-41d4-a716-446655440000",
        "timestamp_utc": "2026-12-19T03:44:00Z",
        "event_type": "dns_query",
        "process": {
            "pid": 88,
            "ppid": 4,
            "image_name": "chrome.exe",
            "image_path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "is_signed": true
        }
    });
    assert_valid("telemetry_event.schema.json", &minimal);

    let decoded: TelemetryEvent =
        serde_json::from_value(minimal).expect("deserialize minimal TelemetryEvent");
    assert_eq!(decoded.event_type, EventType::DnsQuery);
    assert!(decoded.process.command_line.is_none());
    assert!(decoded.metrics_window_60s.is_none());
    assert!(decoded.network_detail.is_none());
    assert!(decoded.script_detail.is_none());
}

#[test]
fn telemetry_event_rejects_unknown_event_type() {
    let invalid = json!({
        "event_id": "550e8400-e29b-41d4-a716-446655440000",
        "timestamp_utc": "2026-12-19T03:44:00Z",
        "event_type": "registry_write",
        "process": {
            "pid": 1,
            "ppid": 0,
            "image_name": "x.exe",
            "image_path": "C:\\x.exe",
            "is_signed": false
        }
    });
    let validator = validator_for("telemetry_event.schema.json");
    assert!(!validator.is_valid(&invalid));
    assert!(serde_json::from_value::<TelemetryEvent>(invalid).is_err());
}

#[test]
fn telemetry_event_covers_every_event_type() {
    let types = [
        EventType::ProcessStart,
        EventType::ProcessStop,
        EventType::FileWriteBurst,
        EventType::NetworkConnect,
        EventType::DnsQuery,
        EventType::PowershellScriptBlock,
    ];
    for event_type in types {
        let mut event = sample_event();
        event.event_type = event_type;
        let value = serde_json::to_value(&event).unwrap();
        assert_valid("telemetry_event.schema.json", &value);
    }
}

#[test]
fn telemetry_event_allows_null_optional_objects() {
    let with_nulls = json!({
        "event_id": "550e8400-e29b-41d4-a716-446655440000",
        "timestamp_utc": "2026-12-19T03:44:00Z",
        "event_type": "network_connect",
        "process": {
            "pid": 10,
            "ppid": 1,
            "image_name": "app.exe",
            "image_path": "C:\\Users\\Public\\app.exe",
            "is_signed": false,
            "signer_name": null
        },
        "network_detail": null,
        "script_detail": null
    });
    assert_valid("telemetry_event.schema.json", &with_nulls);
    let decoded: TelemetryEvent = serde_json::from_value(with_nulls).unwrap();
    assert!(decoded.network_detail.is_none());
    assert!(decoded.script_detail.is_none());
    assert!(decoded.process.signer_name.is_none());
}

#[test]
fn tier1_feature_vector_serializes_to_schema() {
    let mut features = [0.0f32; TIER1_FEATURE_COUNT];
    features[0] = 1.0;
    features[7] = 4.25;
    features[16] = 7.4;
    features[19] = 2.0;
    let vector = Tier1FeatureVector::from_array(features);

    let value = serde_json::to_value(&vector).expect("serialize Tier1FeatureVector");
    assert_eq!(value["features"].as_array().unwrap().len(), 20);
    assert_valid("tier1_feature_vector.schema.json", &value);

    let decoded: Tier1FeatureVector = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, vector);
}

#[test]
fn tier1_feature_vector_rejects_wrong_length() {
    let short = json!({ "features": [0.0, 1.0, 0.0] });
    let validator = validator_for("tier1_feature_vector.schema.json");
    assert!(!validator.is_valid(&short));
    assert!(serde_json::from_value::<Tier1FeatureVector>(short).is_err());
}

#[test]
fn tier2_verdict_serializes_to_schema() {
    let verdict = Tier2TriageVerdict {
        verdict: VerdictLevel::Malicious,
        confidence: 0.93,
        mitre_tactic: MitreTactic::ImpactRansomware,
        recommended_action: ContainmentAction::SuspendProcessTree,
        plain_english_summary: "This program encrypted many files very quickly.".to_string(),
        key_indicators: vec![
            "high-entropy file writes".to_string(),
            "unsigned binary in Temp".to_string(),
        ],
    };
    verdict.validate().expect("schema bounds");

    let value = serde_json::to_value(&verdict).expect("serialize Tier2TriageVerdict");
    assert_valid("tier2_triage_verdict.schema.json", &value);

    let decoded: Tier2TriageVerdict = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, verdict);
}

#[test]
fn tier2_verdict_covers_all_enums() {
    let verdicts = [
        VerdictLevel::Benign,
        VerdictLevel::Suspicious,
        VerdictLevel::Malicious,
    ];
    let tactics = [
        MitreTactic::None,
        MitreTactic::Execution,
        MitreTactic::Persistence,
        MitreTactic::PrivilegeEscalation,
        MitreTactic::DefenseEvasion,
        MitreTactic::CredentialAccess,
        MitreTactic::Discovery,
        MitreTactic::CommandAndControl,
        MitreTactic::Exfiltration,
        MitreTactic::ImpactRansomware,
    ];
    let actions = [
        ContainmentAction::LogOnly,
        ContainmentAction::PromptUser,
        ContainmentAction::SuspendProcessTree,
        ContainmentAction::BlockOutboundIp,
        ContainmentAction::QuarantineFile,
    ];

    for verdict in verdicts {
        for tactic in tactics {
            for action in actions {
                let sample = Tier2TriageVerdict {
                    verdict,
                    confidence: 0.5,
                    mitre_tactic: tactic,
                    recommended_action: action,
                    plain_english_summary: "Enum coverage sample.".to_string(),
                    key_indicators: vec!["coverage".to_string()],
                };
                let value = serde_json::to_value(&sample).unwrap();
                assert_valid("tier2_triage_verdict.schema.json", &value);
            }
        }
    }
}

#[test]
fn tier2_verdict_rejects_additional_properties() {
    let extra = json!({
        "verdict": "benign",
        "confidence": 0.2,
        "mitre_tactic": "none",
        "recommended_action": "log_only",
        "plain_english_summary": "Looks normal.",
        "key_indicators": ["signed"],
        "shell_command": "calc.exe"
    });
    let validator = validator_for("tier2_triage_verdict.schema.json");
    assert!(!validator.is_valid(&extra));
    assert!(serde_json::from_value::<Tier2TriageVerdict>(extra).is_err());
}

#[test]
fn tier2_verdict_rejects_empty_indicators() {
    let empty = json!({
        "verdict": "suspicious",
        "confidence": 0.7,
        "mitre_tactic": "execution",
        "recommended_action": "prompt_user",
        "plain_english_summary": "Needs review.",
        "key_indicators": []
    });
    let validator = validator_for("tier2_triage_verdict.schema.json");
    assert!(!validator.is_valid(&empty));
}
