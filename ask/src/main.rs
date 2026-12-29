//! Answers one question about a 403 alert with a model that runs on this PC.
//!
//! Usage: `403-ask MODEL.gguf < request.json`, where the request is
//! `{"system": "...", "user": "..."}`. The answer is streamed to stdout.
//! It opens no network connection and cannot change anything on the PC.

use llama_cpp_2::context::params::LlamaContextParams;
use llama_cpp_2::llama_backend::LlamaBackend;
use llama_cpp_2::llama_batch::LlamaBatch;
use llama_cpp_2::model::params::LlamaModelParams;
use llama_cpp_2::model::LlamaModel;
use llama_cpp_2::sampling::LlamaSampler;
use llama_cpp_2::token::LlamaToken;
use llama_cpp_2::vocab::LlamaVocab;
use std::error::Error;
use std::io::{Read, Write};
use std::num::NonZeroU32;

const CONTEXT: u32 = 4096;
const MAX_ANSWER: usize = 400;
const MAX_REQUEST: u64 = 16 * 1024;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    system: String,
    user: String,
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

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: 403-ask MODEL.gguf")?;
    let mut input = String::new();
    std::io::stdin()
        .take(MAX_REQUEST)
        .read_to_string(&mut input)?;
    let request: Request = serde_json::from_str(&input)?;

    let mut backend = LlamaBackend::init()?;
    backend.void_logs();
    let model = LlamaModel::load_from_file(&backend, path, &LlamaModelParams::default())?;
    // Leave part of the processor for the person who is waiting.
    let threads = std::thread::available_parallelism()?
        .get()
        .div_ceil(2)
        .clamp(2, 8) as i32;
    let settings = LlamaContextParams::default()
        .with_n_ctx(NonZeroU32::new(CONTEXT))
        .with_n_batch(CONTEXT)
        .with_n_threads(threads)
        .with_n_threads_batch(threads);
    let mut context = model.new_context(&backend, settings)?;

    let vocab = model.vocab();
    let tokens = prompt(&vocab, &request);
    if tokens.len() + MAX_ANSWER > CONTEXT as usize {
        return Err("the question is too long".into());
    }
    let mut batch = LlamaBatch::new(CONTEXT as usize, 1);
    batch.add_sequence(&tokens, 0, false)?;
    context.decode(&mut batch)?;

    let mut sampler = LlamaSampler::greedy();
    let mut out = std::io::stdout().lock();
    for position in tokens.len()..tokens.len() + MAX_ANSWER {
        let token = sampler.sample(&context, batch.n_tokens() - 1);
        if vocab.is_eog(token) {
            break;
        }
        out.write_all(&vocab.token_to_piece(token, false, None))?;
        out.flush()?;
        batch.clear();
        batch.add(token, position as i32, &[0], true)?;
        context.decode(&mut batch)?;
    }
    Ok(())
}
