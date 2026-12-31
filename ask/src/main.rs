//! Answers one question for 403 with a model that runs on this PC.
//!
//! Usage: `403-ask MODEL.gguf < request.json`, where the request is
//! `{"system": "...", "user": "..."}`. With `"grammar": "..."` the answer can
//! only take that form, which the AI guard uses. It is streamed to stdout.
//! For the AI guard it keeps the model's memory of `system` in `MODEL.guard`.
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
use std::path::Path;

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
/// The first list is the same for every case of the AI guard.
fn prompt(vocab: &LlamaVocab<'_>, request: &Request) -> (Vec<LlamaToken>, Vec<LlamaToken>) {
    let marker = |text: &str| vocab.tokenize(text.as_bytes(), false, true);
    let words = |text: &str| vocab.tokenize(text.trim().as_bytes(), false, false);
    let mut system = vec![vocab.bos()];
    system.extend(marker("<|turn>system\n"));
    system.extend(words(&request.system));
    let mut user = marker("<turn|>\n<|turn>user\n");
    user.extend(words(&request.user));
    user.extend(marker("<turn|>\n<|turn>model\n"));
    (system, user)
}

/// Reads `tokens` into the model's memory, after the `at` tokens before them.
fn read(
    context: &mut LlamaContext<'_>,
    batch: &mut LlamaBatch<'_>,
    tokens: &[LlamaToken],
    at: usize,
) -> Result<(), Box<dyn Error>> {
    batch.clear();
    for (index, token) in tokens.iter().enumerate() {
        let last = index + 1 == tokens.len();
        batch.add(*token, (at + index) as i32, &[0], last)?;
    }
    Ok(context.decode(batch)?)
}

/// Reads the task, or takes it from `file` when an earlier run left it there.
/// That saves a good part of the time that a frozen program has to wait.
fn read_task(
    context: &mut LlamaContext<'_>,
    batch: &mut LlamaBatch<'_>,
    task: &[LlamaToken],
    file: &Path,
) -> Result<(), Box<dyn Error>> {
    if file.exists() {
        match context.state_load_file(file, task.len()) {
            Ok(tokens) if tokens == task => return Ok(()),
            // From another version of 403, or damaged.
            _ => context.clear_kv_cache(),
        }
    }
    read(context, batch, task, 0)?;
    // Only a help for next time, so trouble with the disk doesn't matter. The
    // new name comes last, so that half a file is never used.
    let part = file.with_extension("guard.part");
    if context.state_save_file(&part, task).is_err() || std::fs::rename(&part, file).is_err() {
        let _ = std::fs::remove_file(&part);
    }
    Ok(())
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
    let model = LlamaModel::load_from_file(&backend, &path, &LlamaModelParams::default())?;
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
    let (task, question) = prompt(&vocab, &request);
    let asked = task.len() + question.len();
    if asked + max_answer > context_size as usize {
        return Err("the question is too long".into());
    }
    let mut batch = LlamaBatch::new(context_size as usize, 1);
    if request.grammar.is_some() {
        let file = Path::new(&path).with_extension("guard");
        read_task(&mut context, &mut batch, &task, &file)?;
    } else {
        read(&mut context, &mut batch, &task, 0)?;
    }
    read(&mut context, &mut batch, &question, task.len())?;

    let mut greedy = LlamaSampler::greedy();
    let mut form = match &request.grammar {
        Some(grammar) => Some(LlamaSampler::grammar(&model, grammar, "root")?),
        None => None,
    };
    let mut out = std::io::stdout().lock();
    for position in asked..asked + max_answer {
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
