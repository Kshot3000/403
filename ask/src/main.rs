//! Answers one question for 403 with a model that runs on this PC.
//!
//! Usage: `403-ask MODEL.gguf < request.json`, where the request is
//! `{"system": "...", "user": "..."}`. With `"grammar": "..."` the answer can
//! only take that form, which the AI guard uses. It is streamed to stdout.
//! It opens no network connection and cannot change anything on the PC.

use llama_cpp_2::context::params::LlamaContextParams;
use llama_cpp_2::context::LlamaContext;
use llama_cpp_2::llama_backend::LlamaBackend;
use llama_cpp_2::llama_batch::LlamaBatch;
use llama_cpp_2::model::params::LlamaModelParams;
use llama_cpp_2::model::LlamaModel;
use llama_cpp_2::sampling::LlamaSampler;
use llama_cpp_2::token::data::LlamaTokenData;
use llama_cpp_2::token::data_array::LlamaTokenDataArray;
use llama_cpp_2::token::LlamaToken;
use llama_cpp_2::vocab::LlamaVocab;
use std::error::Error;
use std::io::{Read, Write};
use std::num::NonZeroU32;

/// Tokens that the model reads and writes together, and the most it writes.
const CHAT: (u32, usize) = (4096, 400);
const AI_GUARD: (u32, usize) = (8192, 900);
const MAX_REQUEST: u64 = 64 * 1024;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    system: String,
    user: String,
    #[serde(default)]
    grammar: Option<String>,
}

/// Gemma 4 chat format. Only the turn markers are read as markers: the texts are
/// plain words, so an alert cannot end its turn and speak for someone else.
fn prompt(vocab: &LlamaVocab<'_>, request: &Request) -> Vec<LlamaToken> {
    let marker = |text: &str| vocab.tokenize(text.as_bytes(), false, true);
    let words = |text: &str| vocab.tokenize(text.trim().as_bytes(), false, false);
    let mut tokens = vec![vocab.bos()];
    tokens.extend(marker("<|turn>system\n"));
    tokens.extend(words(&request.system));
    tokens.extend(marker("<turn|>\n<|turn>user\n"));
    tokens.extend(words(&request.user));
    tokens.extend(marker("<turn|>\n<|turn>model\n"));
    tokens
}

/// The likeliest token that the form allows. Trying `best` alone first saves
/// checking the whole vocabulary, which is slower than the model itself.
fn in_form(
    form: &mut LlamaSampler,
    context: &LlamaContext<'_>,
    last: i32,
    best: LlamaToken,
) -> LlamaToken {
    let alone = LlamaTokenData::new(best, 0.0, 0.0);
    let mut alone = LlamaTokenDataArray::new(vec![alone], false);
    alone.apply_sampler(form);
    if alone.data[0].logit().is_finite() {
        return best;
    }
    let mut all = context.token_data_array_ith(last);
    all.apply_sampler(form);
    all.sample_token_greedy()
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: 403-ask MODEL.gguf")?;
    let mut input = String::new();
    std::io::stdin()
        .take(MAX_REQUEST)
        .read_to_string(&mut input)?;
    let request: Request = serde_json::from_str(&input)?;
    let (context_size, max_answer) = if request.grammar.is_some() {
        AI_GUARD
    } else {
        CHAT
    };

    let mut backend = LlamaBackend::init()?;
    backend.void_logs();
    let model = LlamaModel::load_from_file(&backend, path, &LlamaModelParams::default())?;
    // Leave part of the processor for the person who is waiting. A program can
    // be frozen while the AI guard thinks, so that gets more.
    let processors = std::thread::available_parallelism()?.get();
    let threads = if request.grammar.is_some() {
        processors.saturating_sub(1)
    } else {
        processors.div_ceil(2)
    };
    let threads = threads.clamp(2, 8) as i32;
    let settings = LlamaContextParams::default()
        .with_n_ctx(NonZeroU32::new(context_size))
        .with_n_batch(context_size)
        .with_n_threads(threads)
        .with_n_threads_batch(threads);
    let mut context = model.new_context(&backend, settings)?;

    let vocab = model.vocab();
    let tokens = prompt(&vocab, &request);
    if tokens.len() + max_answer > context_size as usize {
        return Err("the question is too long".into());
    }
    let mut batch = LlamaBatch::new(context_size as usize, 1);
    batch.add_sequence(&tokens, 0, false)?;
    context.decode(&mut batch)?;

    let mut greedy = LlamaSampler::greedy();
    let mut form = match &request.grammar {
        Some(grammar) => Some(LlamaSampler::grammar(&model, grammar, "root")?),
        None => None,
    };
    let mut out = std::io::stdout().lock();
    for position in tokens.len()..tokens.len() + max_answer {
        let last = batch.n_tokens() - 1;
        let mut token = greedy.sample(&context, last);
        if let Some(form) = &mut form {
            token = in_form(form, &context, last, token);
        }
        if vocab.is_eog(token) {
            break;
        }
        if let Some(form) = &mut form {
            form.accept(token);
        }
        out.write_all(&vocab.token_to_piece(token, false, None))?;
        out.flush()?;
        batch.clear();
        batch.add(token, position as i32, &[0], true)?;
        context.decode(&mut batch)?;
    }
    Ok(())
}
