//! The models that a person can choose.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Claude,
    Chatgpt,
    Muse,
    /// Gemma, in the helper that comes with 403.
    BuiltIn,
    Ollama,
    LmStudio,
}

/// How a provider wants to be spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// Anthropic's Messages API.
    Messages,
    /// OpenAI's Responses API, which Meta offers too.
    Responses,
    /// Ollama's own API. Its OpenAI copy can't set how much the model reads,
    /// and quietly drops what does not fit.
    Ollama,
    /// The older chat completions API, which LM Studio offers.
    Completions,
    /// One question to `403-ask.exe`.
    Helper,
}

impl Provider {
    pub const ALL: [Self; 6] = [
        Self::Claude,
        Self::Chatgpt,
        Self::Muse,
        Self::BuiltIn,
        Self::Ollama,
        Self::LmStudio,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Chatgpt => "chatgpt",
            Self::Muse => "muse",
            Self::BuiltIn => "built_in",
            Self::Ollama => "ollama",
            Self::LmStudio => "lm_studio",
        }
    }

    pub fn style(self) -> Style {
        match self {
            Self::Claude => Style::Messages,
            Self::Chatgpt | Self::Muse => Style::Responses,
            Self::BuiltIn => Style::Helper,
            Self::Ollama => Style::Ollama,
            Self::LmStudio => Style::Completions,
        }
    }

    /// Evidence leaves the PC, and the person needs an API key.
    pub fn is_hosted(self) -> bool {
        matches!(self, Self::Claude | Self::Chatgpt | Self::Muse)
    }

    /// Fixed, so that nothing on the PC can point 403 and its key elsewhere.
    pub(crate) fn base(self) -> &'static str {
        match self {
            Self::Claude => "https://api.anthropic.com/v1",
            Self::Chatgpt => "https://api.openai.com/v1",
            Self::Muse => "https://api.meta.ai/v1",
            Self::Ollama => "http://127.0.0.1:11434",
            Self::LmStudio => "http://127.0.0.1:1234/v1",
            Self::BuiltIn => "",
        }
    }

    /// Used until the person picks another one. Empty when only they can know.
    pub fn default_model(self) -> &'static str {
        match self {
            Self::Claude => "claude-opus-5-6",
            Self::Chatgpt => "gpt-6.2-sol",
            Self::Muse => "muse-spark-1.3",
            Self::BuiltIn => "Gemma 4 E4B",
            Self::Ollama | Self::LmStudio => "",
        }
    }
}

impl From<&Choice> for common::guard::Investigator {
    fn from(choice: &Choice) -> Self {
        Self {
            provider: choice.provider.id().to_string(),
            model: choice.model.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    pub provider: Provider,
    pub model: String,
}

impl Choice {
    pub fn usual(provider: Provider) -> Self {
        Self {
            provider,
            model: provider.default_model().to_string(),
        }
    }

    /// Model names go into web addresses and JSON, so keep them plain.
    pub fn is_valid(&self) -> bool {
        let model = self.model.as_str();
        !model.is_empty()
            && model.len() <= 120
            && model
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || " .:-_/@".contains(ch))
    }
}
