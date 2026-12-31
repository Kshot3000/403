//! What goes to each provider, and how to read what comes back.

use crate::http::{Call, Http, Reply, Trouble};
use crate::provider::{Choice, Provider, Style};
use common::guard::CaseFailure;
use serde_json::{json, Value};
use std::time::Duration;

/// Room for thinking and for an answer.
const MAX_ANSWER_TOKENS: u32 = 16_000;
/// What a model on this PC may read and write together.
const LOCAL_CONTEXT_TOKENS: u32 = 16_384;
const LOCAL_ANSWER_TOKENS: u32 = 4_096;

/// Why there is no answer, with the provider's own words when it gave some.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: CaseFailure,
    pub detail: Option<String>,
}

impl From<CaseFailure> for Failure {
    fn from(kind: CaseFailure) -> Self {
        Self { kind, detail: None }
    }
}

/// Something that the model can ask for.
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub parameters: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

pub struct ToolResult {
    pub id: String,
    pub text: String,
    pub failed: bool,
}

#[derive(Debug, PartialEq)]
pub enum Turn {
    Calls(Vec<ToolCall>),
    /// The model wrote text without asking for a tool.
    Talk,
    /// The answer broke its own format. Send the same request again.
    Again,
}

/// A conversation with a hosted model.
pub struct Conversation<'a> {
    choice: &'a Choice,
    key: &'a str,
    system: String,
    tools: &'a [Tool],
    messages: Vec<Value>,
}

impl<'a> Conversation<'a> {
    pub fn new(choice: &'a Choice, key: &'a str, system: String, tools: &'a [Tool]) -> Self {
        Self {
            choice,
            key,
            system,
            tools,
            messages: Vec::new(),
        }
    }

    pub fn say(&mut self, text: &str) {
        self.messages.push(json!({"role": "user", "content": text}));
    }

    pub fn give(&mut self, results: Vec<ToolResult>) {
        if self.choice.provider.style() == Style::Messages {
            // One message for all of them, or the API refuses it.
            let content: Vec<Value> = results
                .into_iter()
                .map(|result| {
                    json!({
                        "type": "tool_result",
                        "tool_use_id": result.id,
                        "content": result.text,
                        "is_error": result.failed,
                    })
                })
                .collect();
            self.messages
                .push(json!({"role": "user", "content": content}));
        } else {
            self.messages.extend(results.into_iter().map(|result| {
                let text = if result.failed {
                    format!("Error: {}", result.text)
                } else {
                    result.text
                };
                json!({
                    "type": "function_call_output",
                    "call_id": result.id,
                    "output": text,
                })
            }));
        }
    }

    /// Sends the conversation and adds the answer to it.
    pub fn next(&mut self, http: &dyn Http, time: Duration) -> Result<Turn, Failure> {
        let reply = send(http, &self.request(time))?;
        let body: Value = serde_json::from_str(&reply.body).map_err(|_| CaseFailure::BadAnswer)?;
        match self.choice.provider.style() {
            Style::Messages => self.read_message(&body),
            _ => self.read_response(&body),
        }
    }

    fn request(&self, time: Duration) -> Call {
        let model = self.choice.model.as_str();
        let base = self.choice.provider.base();
        if self.choice.provider.style() == Style::Messages {
            let tools: Vec<Value> = self
                .tools
                .iter()
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "input_schema": tool.parameters,
                        "strict": true,
                    })
                })
                .collect();
            let mut body = json!({
                "model": model,
                "max_tokens": MAX_ANSWER_TOKENS,
                "system": self.system,
                "tools": tools,
                "messages": self.messages,
                "output_config": {"effort": "medium"},
                "cache_control": {"type": "ephemeral"},
            });
            let mut headers = headers(self.choice.provider, self.key);
            if has_fallback(model) {
                // A safety check can stop a question about malware by mistake.
                // This lets another Claude model answer it.
                body["fallbacks"] = json!("default");
                headers.push((
                    "anthropic-beta",
                    "server-side-fallback-2026-07-01".to_string(),
                ));
            }
            return Call {
                url: format!("{base}/messages"),
                headers,
                body: Some(body.to_string()),
                time,
            };
        }
        let tools: Vec<Value> = self
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                    "strict": true,
                })
            })
            .collect();
        let body = json!({
            "model": model,
            "instructions": self.system,
            "input": self.messages,
            "tools": tools,
            "max_output_tokens": MAX_ANSWER_TOKENS,
            "reasoning": {"effort": "medium"},
            // The provider should not keep the conversation. The model's
            // earlier thoughts travel along instead, encrypted.
            "store": false,
            "include": ["reasoning.encrypted_content"],
        });
        Call {
            url: format!("{base}/responses"),
            headers: headers(self.choice.provider, self.key),
            body: Some(body.to_string()),
            time,
        }
    }

    fn read_message(&mut self, body: &Value) -> Result<Turn, Failure> {
        let stop = body["stop_reason"].as_str().unwrap_or("");
        match stop {
            "refusal" => return Err(CaseFailure::Refused.into()),
            "schema_enforcement_failed" => return Ok(Turn::Again),
            "tool_use" | "end_turn" | "stop_sequence" | "pause_turn" => {}
            _ => return Err(CaseFailure::BadAnswer.into()),
        }
        let content = body["content"].as_array().ok_or(CaseFailure::BadAnswer)?;
        let content = without_abandoned_parts(content);
        let calls = content
            .iter()
            .filter(|part| stop == "tool_use" && part["type"] == "tool_use")
            .map(|part| ToolCall {
                id: text(&part["id"]),
                name: text(&part["name"]),
                arguments: part["input"].clone(),
            })
            .collect::<Vec<_>>();
        if !content.is_empty() {
            self.messages
                .push(json!({"role": "assistant", "content": content}));
        }
        Ok(turn(calls))
    }

    fn read_response(&mut self, body: &Value) -> Result<Turn, Failure> {
        if body["status"] != "completed" {
            let refused = body["incomplete_details"]["reason"] == "content_filter";
            return Err(Failure {
                kind: if refused {
                    CaseFailure::Refused
                } else {
                    CaseFailure::BadAnswer
                },
                detail: said(body),
            });
        }
        let output = body["output"].as_array().ok_or(CaseFailure::BadAnswer)?;
        let calls: Vec<_> = output
            .iter()
            .filter(|item| item["type"] == "function_call")
            .map(|item| ToolCall {
                id: text(&item["call_id"]),
                name: text(&item["name"]),
                arguments: item["arguments"]
                    .as_str()
                    .and_then(|json| serde_json::from_str(json).ok())
                    .unwrap_or(Value::Null),
            })
            .collect();
        let refused = output
            .iter()
            .filter_map(|item| item["content"].as_array())
            .flatten()
            .any(|part| part["type"] == "refusal");
        if calls.is_empty() && refused {
            return Err(CaseFailure::Refused.into());
        }
        self.messages.extend(output.iter().cloned());
        Ok(turn(calls))
    }
}

fn turn(calls: Vec<ToolCall>) -> Turn {
    if calls.is_empty() {
        Turn::Talk
    } else {
        Turn::Calls(calls)
    }
}

/// When another Claude model took over in the middle of an answer, the first
/// model's thoughts and tool calls before that point must not be sent back.
fn without_abandoned_parts(content: &[Value]) -> Vec<Value> {
    let last = content.iter().rposition(|part| part["type"] == "fallback");
    content
        .iter()
        .enumerate()
        .filter(|(index, part)| {
            last.is_none_or(|last| *index >= last)
                || part["type"] == "text"
                || part["type"] == "fallback"
        })
        .map(|(_, part)| part.clone())
        .collect()
}

/// Only these offer `fallbacks: "default"`.
fn has_fallback(model: &str) -> bool {
    ["claude-opus-5", "claude-sonnet-5-", "claude-fable-5-"]
        .iter()
        .any(|start| model.starts_with(start))
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn headers(provider: Provider, key: &str) -> Vec<(&'static str, String)> {
    match provider {
        Provider::Claude => vec![
            ("x-api-key", key.to_string()),
            ("anthropic-version", "2026-10-21".to_string()),
        ],
        Provider::Chatgpt | Provider::Muse => {
            vec![("authorization", format!("Bearer {key}"))]
        }
        Provider::BuiltIn | Provider::Ollama | Provider::LmStudio => Vec::new(),
    }
}

/// Asks a model on this PC one question. The answer is JSON in the given form.
pub fn ask_local(
    http: &dyn Http,
    choice: &Choice,
    system: &str,
    user: &str,
    form: &Value,
    time: Duration,
) -> Result<String, Failure> {
    let messages = json!([
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]);
    let base = choice.provider.base();
    let ollama = choice.provider.style() == Style::Ollama;
    let (url, body) = if ollama {
        (
            format!("{base}/api/chat"),
            json!({
                "model": choice.model,
                "messages": messages,
                "stream": false,
                "format": form,
                "options": {
                    "num_ctx": LOCAL_CONTEXT_TOKENS,
                    "num_predict": LOCAL_ANSWER_TOKENS,
                    "temperature": 0,
                },
            }),
        )
    } else {
        (
            format!("{base}/chat/completions"),
            json!({
                "model": choice.model,
                "messages": messages,
                "stream": false,
                "max_tokens": LOCAL_ANSWER_TOKENS,
                "temperature": 0,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": "verdict", "strict": true, "schema": form},
                },
            }),
        )
    };
    let reply = send(
        http,
        &Call {
            url,
            headers: Vec::new(),
            body: Some(body.to_string()),
            time,
        },
    )?;
    let body: Value = serde_json::from_str(&reply.body).map_err(|_| CaseFailure::BadAnswer)?;
    let message = if ollama {
        &body["message"]
    } else {
        &body["choices"][0]["message"]
    };
    message["content"]
        .as_str()
        .filter(|answer| !answer.trim().is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| CaseFailure::BadAnswer.into())
}

/// Names of the models that this key or this PC can use for the AI guard.
pub fn models(http: &dyn Http, provider: Provider, key: &str) -> Result<Vec<String>, Failure> {
    let base = provider.base();
    let url = match provider.style() {
        Style::Helper => return Ok(vec![provider.default_model().to_string()]),
        Style::Ollama => format!("{base}/api/tags"),
        Style::Messages => format!("{base}/models?limit=100"),
        Style::Responses | Style::Completions => format!("{base}/models"),
    };
    let reply = send(
        http,
        &Call {
            url,
            headers: headers(provider, key),
            body: None,
            time: Duration::from_secs(20),
        },
    )?;
    let body: Value = serde_json::from_str(&reply.body).map_err(|_| CaseFailure::BadAnswer)?;
    let (list, name) = match provider.style() {
        Style::Ollama => (&body["models"], "name"),
        _ => (&body["data"], "id"),
    };
    let mut names: Vec<String> = list
        .as_array()
        .ok_or(CaseFailure::BadAnswer)?
        .iter()
        .filter_map(|model| model[name].as_str())
        .filter(|model| fits(provider, model))
        .map(ToString::to_string)
        .filter(|model| {
            Choice {
                provider,
                model: model.clone(),
            }
            .is_valid()
        })
        .collect();
    names.sort_unstable();
    names.reverse();
    names.truncate(60);
    Ok(names)
}

/// Leaves out models that can't do this job, such as ones that draw or speak.
fn fits(provider: Provider, model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    match provider {
        // Older ones don't know the settings that 403 sends.
        Provider::Claude => [
            "claude-3",
            "claude-haiku-4",
            "claude-opus-4-1",
            "claude-opus-4-2",
        ]
        .iter()
        .chain(&["claude-sonnet-4-2", "claude-sonnet-4-5", "claude-opus-4-0"])
        .all(|old| !lower.starts_with(old)),
        Provider::Chatgpt => {
            let version = lower.strip_prefix("gpt-").unwrap_or("");
            version.starts_with(|first: char| ('5'..='9').contains(&first))
                && [
                    "audio",
                    "chat",
                    "codex",
                    "image",
                    "realtime",
                    "search",
                    "tts",
                    "transcribe",
                ]
                .iter()
                .all(|other| !lower.contains(other))
        }
        // Meta may use what is sent to a "contributor" model.
        Provider::Muse => lower.starts_with("muse-spark") && !lower.contains("contributor"),
        _ => !lower.contains("embed"),
    }
}

/// One more try when the provider is busy.
fn send(http: &dyn Http, call: &Call) -> Result<Reply, Failure> {
    let mut reply = try_once(http, call)?;
    if matches!(reply.status, 500..=599) && call.time > Duration::from_secs(20) {
        std::thread::sleep(PAUSE);
        reply = try_once(http, call)?;
    }
    if reply.status == 200 {
        return Ok(reply);
    }
    let body: Value = serde_json::from_str(&reply.body).unwrap_or(Value::Null);
    let detail = said(&body);
    let about_money = detail.as_deref().is_some_and(|detail| {
        let detail = detail.to_ascii_lowercase();
        ["credit", "billing", "quota"]
            .iter()
            .any(|word| detail.contains(word))
    });
    let kind = match reply.status {
        402 | 429 => CaseFailure::Limit,
        _ if about_money => CaseFailure::Limit,
        401 | 403 => CaseFailure::Key,
        408 | 504 => CaseFailure::TimedOut,
        500..=599 => CaseFailure::Unreachable,
        _ => CaseFailure::Other,
    };
    Err(Failure { kind, detail })
}

const PAUSE: Duration = if cfg!(test) {
    Duration::ZERO
} else {
    Duration::from_secs(3)
};

fn try_once(http: &dyn Http, call: &Call) -> Result<Reply, Failure> {
    http.send(call).map_err(|trouble| {
        match trouble {
            Trouble::TimedOut => CaseFailure::TimedOut,
            Trouble::Unreachable => CaseFailure::Unreachable,
        }
        .into()
    })
}

/// The provider's message about an error, short enough to show.
fn said(body: &Value) -> Option<String> {
    let error = &body["error"];
    let text = error["message"].as_str().or_else(|| error.as_str())?;
    let text: String = text
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(240)
        .collect();
    // OpenAI repeats part of a wrong key.
    Some(
        text.split(' ')
            .map(|word| if word.contains("sk-") { "(key)" } else { word })
            .collect::<Vec<_>>()
            .join(" "),
    )
}
