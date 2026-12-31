//! Optional chat model for questions about an alert.
//!
//! Nothing is downloaded until the person asks for it. The model file is fetched
//! with Windows' own `curl.exe`, checked against a fixed SHA-256, and kept in the
//! person's profile. `403-ask.exe` answers offline. Neither runs with more rights
//! than the person, and an answer never changes what 403 blocks. The AI guard can
//! use the same model, and then the service checks what it answers.

use common::guard::CaseFailure;
use investigator::Helper;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const MAX_TEXT: usize = 8 * 1024;

/// The one model file that 403 accepts.
#[derive(Clone)]
pub struct Model {
    pub url: String,
    /// Protocols curl may use, in its own syntax.
    pub protocols: &'static str,
    pub bytes: u64,
    pub sha256: String,
}

impl Model {
    /// Gemma 4 E4B, Apache-2.0, 4-bit, pinned to one revision.
    pub fn gemma() -> Self {
        Self {
            url: "https://huggingface.co/unsloth/gemma-4-E4B-it-GGUF/resolve/bfc15c382204943c3a8fff0c750b94ae2364d7a3/gemma-4-E4B-it-Q4_K_M.gguf".into(),
            protocols: "=https",
            bytes: 4_977_171_584,
            sha256: "85a896a047553e842f25297ee5b031d64ff30147d9c4af17b1e4b394cd1fab87".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// This PC or this copy of 403 cannot run the model.
    Unsupported,
    Missing,
    Downloading,
    Checking,
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    Download,
    Damaged,
    Disk,
    Answer,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Answer {
    /// Tells the answer to one question from the answer to the next.
    pub id: u64,
    pub text: String,
    pub running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChatStatus {
    pub phase: Phase,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub problem: Option<Problem>,
    pub answer: Answer,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub system: String,
    pub user: String,
}

#[derive(Default)]
struct State {
    /// Set while a download or its check is running.
    busy: Option<Phase>,
    stop_download: bool,
    download: Option<Child>,
    problem: Option<Problem>,
    helper: Option<Child>,
    answer_id: u64,
    answer: Vec<u8>,
    answering: bool,
    stop_answer: bool,
    /// Looks into a case for the AI guard.
    investigator: Option<Child>,
}

#[derive(Clone)]
pub struct Chat {
    model: Model,
    file: PathBuf,
    partial: PathBuf,
    helper: PathBuf,
    state: Arc<Mutex<State>>,
}

impl Chat {
    pub fn new(folder: &Path, helper: PathBuf, model: Model) -> Self {
        Self {
            file: folder.join("gemma-4-e4b.gguf"),
            partial: folder.join("gemma-4-e4b.gguf.part"),
            helper,
            model,
            state: Arc::default(),
        }
    }

    /// The model in the person's profile, and the helper beside `403.exe`.
    pub fn for_this_pc() -> Self {
        let profile = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let folder = profile.unwrap_or_else(std::env::temp_dir).join("403");
        let program = std::env::current_exe().unwrap_or_default();
        Self::new(
            &folder.join("chat"),
            program.with_file_name("403-ask.exe"),
            Model::gemma(),
        )
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn installed(&self) -> bool {
        size(&self.file) == self.model.bytes
    }

    pub fn status(&self) -> ChatStatus {
        let state = self.state();
        let phase = match state.busy {
            Some(phase) => phase,
            None if !processor_is_supported() || !self.helper.is_file() => Phase::Unsupported,
            None if self.installed() => Phase::Ready,
            None => Phase::Missing,
        };
        let text = String::from_utf8_lossy(&state.answer);
        ChatStatus {
            phase,
            done_bytes: match phase {
                Phase::Ready => self.model.bytes,
                _ => size(&self.partial),
            },
            total_bytes: self.model.bytes,
            problem: state.problem,
            answer: Answer {
                id: state.answer_id,
                // A letter can arrive in two parts.
                text: text.trim_end_matches('\u{FFFD}').to_string(),
                running: state.answering,
            },
        }
    }

    /// Starts the download, or carries on where the last one stopped.
    pub fn download(&self) {
        if self.status().phase != Phase::Missing {
            return;
        }
        {
            let mut state = self.state();
            if state.busy.is_some() {
                return;
            }
            state.busy = Some(Phase::Downloading);
            state.stop_download = false;
            state.problem = None;
        }
        let chat = self.clone();
        thread::spawn(move || {
            let result = chat.fetch();
            let mut state = chat.state();
            state.busy = None;
            state.download = None;
            if !state.stop_download {
                state.problem = result.err();
            }
        });
    }

    fn fetch(&self) -> Result<(), Problem> {
        let folder = self.partial.parent().ok_or(Problem::Disk)?;
        fs::create_dir_all(folder).map_err(|_| Problem::Disk)?;
        if size(&self.partial) > self.model.bytes {
            fs::remove_file(&self.partial).map_err(|_| Problem::Disk)?;
        }
        if size(&self.partial) < self.model.bytes {
            self.run_curl()?;
        }
        if size(&self.partial) != self.model.bytes {
            return Err(Problem::Download);
        }
        self.state().busy = Some(Phase::Checking);
        let found = self.hash_partial().map_err(|_| Problem::Disk)?;
        if self.state().stop_download {
            return Ok(());
        }
        if found != self.model.sha256 {
            let _ = fs::remove_file(&self.partial);
            return Err(Problem::Damaged);
        }
        fs::rename(&self.partial, &self.file).map_err(|_| Problem::Disk)
    }

    fn run_curl(&self) -> Result<(), Problem> {
        let mut command = quiet(&curl());
        command
            // Ignore any curl settings file.
            .args(["--disable", "--silent", "--fail", "--location"])
            .args(["--proto", self.model.protocols])
            .args(["--proto-redir", self.model.protocols])
            .args(["--retry", "5", "--connect-timeout", "30"])
            .args(["--speed-limit", "1000", "--speed-time", "60"])
            .args(["--continue-at", "-", "--output"])
            .arg(&self.partial)
            .arg(&self.model.url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        {
            let mut state = self.state();
            if state.stop_download {
                return Err(Problem::Download);
            }
            state.download = Some(command.spawn().map_err(|_| Problem::Download)?);
        }
        loop {
            thread::sleep(Duration::from_millis(100));
            let mut state = self.state();
            let child = state.download.as_mut().ok_or(Problem::Download)?;
            match child.try_wait().map_err(|_| Problem::Download)? {
                None => {}
                Some(status) if status.success() => return Ok(()),
                // curl's code for a write that failed, usually a full disk.
                Some(status) if status.code() == Some(23) => return Err(Problem::Disk),
                Some(_) => return Err(Problem::Download),
            }
        }
    }

    fn hash_partial(&self) -> io::Result<String> {
        let mut file = File::open(&self.partial)?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0; 1024 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 || self.state().stop_download {
                break;
            }
            hash.update(&buffer[..read]);
        }
        Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Keeps what was fetched, so that the download can carry on later.
    pub fn stop_download(&self) {
        let mut state = self.state();
        state.stop_download = true;
        if let Some(child) = state.download.as_mut() {
            let _ = child.kill();
        }
    }

    /// Frees the disk space. Only touches files that 403 writes. The last one is
    /// what `403-ask.exe` keeps to start faster.
    pub fn remove(&self) {
        let mut state = self.state();
        if state.busy.is_some() || state.answering || state.investigator.is_some() {
            return;
        }
        state.problem = None;
        let notes = self.file.with_extension("guard");
        for file in [&self.file, &self.partial, &notes] {
            if file.exists() && fs::remove_file(file).is_err() {
                state.problem = Some(Problem::Disk);
            }
        }
    }

    /// Starts an answer. `status` shows its words as they come.
    pub fn ask(&self, question: &Question) {
        if self.status().phase != Phase::Ready
            || question.system.len() + question.user.len() > MAX_TEXT
        {
            return;
        }
        let mut state = self.state();
        if state.answering {
            return;
        }
        state.answer_id += 1;
        state.answer.clear();
        state.problem = None;
        state.stop_answer = false;
        match self.start_helper(question) {
            Ok((child, output)) => {
                state.helper = Some(child);
                state.answering = true;
                let chat = self.clone();
                thread::spawn(move || chat.collect(output));
            }
            Err(_) => state.problem = Some(Problem::Answer),
        }
    }

    fn start_helper(&self, question: &impl Serialize) -> io::Result<(Child, impl Read)> {
        let mut child = quiet(&self.helper)
            .arg(&self.file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let sent = match child.stdin.take() {
            Some(mut input) => input.write_all(&serde_json::to_vec(question)?),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        };
        match (sent, child.stdout.take()) {
            (Ok(()), Some(output)) => Ok((child, output)),
            (sent, _) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(sent.err().unwrap_or(io::ErrorKind::BrokenPipe.into()))
            }
        }
    }

    fn collect(&self, mut output: impl Read) {
        let mut buffer = [0; 1024];
        while let Ok(read @ 1..) = output.read(&mut buffer) {
            self.state().answer.extend_from_slice(&buffer[..read]);
        }
        let child = self.state().helper.take();
        let finished = child.is_some_and(|mut child| child.wait().is_ok_and(|s| s.success()));
        let mut state = self.state();
        state.answering = false;
        if !state.stop_answer && (!finished || state.answer.is_empty()) {
            state.problem = Some(Problem::Answer);
        }
    }

    pub fn stop_answer(&self) {
        let mut state = self.state();
        state.stop_answer = true;
        if let Some(child) = state.helper.as_mut() {
            let _ = child.kill();
        }
    }

    /// Called when 403.exe closes, so that nothing it started keeps running.
    pub fn stop_all(&self) {
        self.stop_download();
        self.stop_answer();
        if let Some(child) = self.state().investigator.as_mut() {
            let _ = child.kill();
        }
    }

    pub fn dispatch(&self, action: &str, question: Option<Question>) -> Result<ChatStatus, String> {
        match (action, question) {
            ("status", _) => {}
            ("download", _) => self.download(),
            ("stop_download", _) => self.stop_download(),
            ("remove", _) => self.remove(),
            ("ask", Some(question)) => self.ask(&question),
            ("stop_answer", _) => self.stop_answer(),
            _ => return Err("unknown chat action".into()),
        }
        Ok(self.status())
    }
}

impl Helper for Chat {
    fn is_ready(&self) -> bool {
        self.status().phase == Phase::Ready
    }

    fn ask(
        &self,
        system: &str,
        user: &str,
        grammar: &str,
        time: Duration,
    ) -> Result<String, CaseFailure> {
        if !self.is_ready() {
            return Err(CaseFailure::Unreachable);
        }
        let question = json!({"system": system, "user": user, "grammar": grammar});
        let (child, mut output) = self
            .start_helper(&question)
            .map_err(|_| CaseFailure::Unreachable)?;
        self.state().investigator = Some(child);
        let reader = thread::spawn(move || {
            let mut answer = Vec::new();
            output.read_to_end(&mut answer).map(|_| answer)
        });
        let started = Instant::now();
        let finished = loop {
            thread::sleep(Duration::from_millis(100));
            let mut state = self.state();
            let Some(child) = state.investigator.as_mut() else {
                break false;
            };
            if let Ok(Some(status)) = child.try_wait() {
                break status.success();
            }
            if started.elapsed() > time {
                let _ = child.kill();
                let _ = child.wait();
                state.investigator = None;
                return Err(CaseFailure::TimedOut);
            }
        };
        self.state().investigator = None;
        match reader.join() {
            Ok(Ok(answer)) if finished => {
                String::from_utf8(answer).map_err(|_| CaseFailure::BadAnswer)
            }
            _ => Err(CaseFailure::Other),
        }
    }
}

fn size(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |data| data.len())
}

/// `403-ask.exe` is built for processors with AVX2, which is nearly all since 2015.
fn processor_is_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    return std::is_x86_feature_detected!("avx2")
        && std::is_x86_feature_detected!("fma")
        && std::is_x86_feature_detected!("bmi2")
        && std::is_x86_feature_detected!("f16c");
    #[cfg(not(target_arch = "x86_64"))]
    false
}

fn curl() -> PathBuf {
    if cfg!(windows) {
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(windows).join("System32").join("curl.exe")
    } else {
        "curl".into()
    }
}

/// A command with no window that gives way to the programs in use.
fn quiet(program: &Path) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x4000;
        command.creation_flags(CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS);
    }
    command
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    const CONTENTS: &[u8] = b"model file";

    /// A folder with a "remote" model that curl reads through file://.
    fn setup(name: &str, sha256: Option<&str>) -> (PathBuf, Chat) {
        let folder = std::env::temp_dir().join(format!("403-chat-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let remote = folder.join("remote");
        fs::write(&remote, CONTENTS).unwrap();
        let path = remote.display().to_string().replace('\\', "/");
        let real: String = Sha256::digest(CONTENTS)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let model = Model {
            url: format!("file:///{}", path.trim_start_matches('/')),
            protocols: "=file",
            bytes: CONTENTS.len() as u64,
            sha256: sha256.unwrap_or(&real).into(),
        };
        let helper = folder.join("helper");
        fs::write(&helper, "").unwrap();
        let chat = Chat::new(&folder.join("chat"), helper, model);
        (folder, chat)
    }

    fn settle(chat: &Chat) -> ChatStatus {
        let start = Instant::now();
        loop {
            let status = chat.status();
            let busy = matches!(status.phase, Phase::Downloading | Phase::Checking);
            if !busy && !status.answer.running {
                return status;
            }
            assert!(start.elapsed() < Duration::from_secs(60), "{status:?}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn nothing_is_fetched_until_the_person_asks() {
        let (folder, chat) = setup("idle", None);
        assert_eq!(chat.status().phase, Phase::Missing);
        assert!(!folder.join("chat").exists());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn downloads_checks_and_removes_the_model() {
        let (folder, chat) = setup("whole", None);
        chat.download();
        let status = settle(&chat);
        assert_eq!((status.phase, status.problem), (Phase::Ready, None));
        assert_eq!(fs::read(&chat.file).unwrap(), CONTENTS);
        chat.remove();
        assert_eq!(chat.status().phase, Phase::Missing);
        assert!(!chat.file.exists());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn carries_on_a_stopped_download() {
        let (folder, chat) = setup("resume", None);
        fs::create_dir_all(folder.join("chat")).unwrap();
        fs::write(&chat.partial, &CONTENTS[..4]).unwrap();
        assert_eq!(chat.status().done_bytes, 4);
        chat.download();
        assert_eq!(settle(&chat).phase, Phase::Ready);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_changed_file_is_deleted_and_never_used() {
        let (folder, chat) = setup("changed", Some("00"));
        chat.download();
        let status = settle(&chat);
        assert_eq!(status.phase, Phase::Missing);
        assert_eq!(status.problem, Some(Problem::Damaged));
        assert!(!chat.file.exists() && !chat.partial.exists());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_failed_download_is_reported() {
        let (folder, chat) = setup("failed", None);
        fs::remove_file(folder.join("remote")).unwrap();
        chat.download();
        assert_eq!(settle(&chat).problem, Some(Problem::Download));
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn without_the_helper_there_is_nothing_to_offer() {
        let (folder, chat) = setup("helper", None);
        fs::remove_file(folder.join("helper")).unwrap();
        assert_eq!(chat.status().phase, Phase::Unsupported);
        chat.download();
        assert!(!folder.join("chat").exists());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn only_the_pinned_https_file_is_allowed() {
        let model = Model::gemma();
        assert!(model.url.starts_with("https://huggingface.co/"));
        assert!(!model.url.contains("/main/"));
        assert_eq!(model.protocols, "=https");
        assert_eq!(model.sha256.len(), 64);
    }

    #[cfg(unix)]
    fn script(folder: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt;
        let helper = folder.join("helper");
        fs::write(&helper, text).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    fn question() -> Question {
        Question {
            system: "s".into(),
            user: "is it safe?".into(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_answer_is_collected_and_can_be_stopped() {
        let (folder, chat) = setup("answer", None);
        chat.ask(&question());
        assert_eq!(chat.status().answer.id, 0, "no model, so no answer");
        chat.download();
        settle(&chat);

        script(&folder, "#!/bin/sh\ncat\n");
        chat.ask(&question());
        let answer = settle(&chat).answer;
        assert_eq!(answer.id, 1);
        assert!(answer.text.contains("is it safe?"));

        script(&folder, "#!/bin/sh\nexec sleep 60\n");
        chat.ask(&question());
        assert!(chat.status().answer.running);
        chat.stop_answer();
        let status = settle(&chat);
        assert_eq!((status.answer.id, status.problem), (2, None));

        script(&folder, "#!/bin/sh\nexit 1\n");
        chat.ask(&question());
        assert_eq!(settle(&chat).problem, Some(Problem::Answer));
        fs::remove_dir_all(folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_ai_guard_gets_a_whole_answer_or_a_reason() {
        let ask = |chat: &Chat, time| Helper::ask(chat, "s", "is it safe?", "root", time);
        let (folder, chat) = setup("guard", None);
        let minute = Duration::from_secs(60);
        assert_eq!(ask(&chat, minute), Err(CaseFailure::Unreachable));
        chat.download();
        settle(&chat);

        script(&folder, "#!/bin/sh\ncat\n");
        assert!(ask(&chat, minute).unwrap().contains("grammar"));
        script(&folder, "#!/bin/sh\nexit 1\n");
        assert_eq!(ask(&chat, minute), Err(CaseFailure::Other));
        script(&folder, "#!/bin/sh\nexec sleep 60\n");
        assert_eq!(
            ask(&chat, Duration::from_millis(200)),
            Err(CaseFailure::TimedOut)
        );
        fs::remove_dir_all(folder).unwrap();
    }

    /// The real 5 GB download and a real answer. Set `ASK_EXE` to the built helper:
    /// `cargo test -p desktop-app -- --ignored real_model --nocapture`
    #[test]
    #[ignore = "downloads 5 GB"]
    fn real_model_answers_a_question() {
        let helper = PathBuf::from(std::env::var_os("ASK_EXE").expect("ASK_EXE"));
        let folder = std::env::temp_dir().join("403-chat-real");
        let chat = Chat::new(&folder, helper, Model::gemma());
        let wait = |done: &dyn Fn(&ChatStatus) -> bool| {
            let start = Instant::now();
            loop {
                let status = chat.status();
                if done(&status) {
                    return (status, start.elapsed());
                }
                assert!(start.elapsed() < Duration::from_secs(1500), "{status:?}");
                thread::sleep(Duration::from_millis(200));
            }
        };

        chat.download();
        wait(&|s| s.done_bytes > 100_000_000 || s.problem.is_some());
        chat.stop_download();
        let (stopped, _) = wait(&|s| s.phase != Phase::Downloading);
        println!(
            "stopped at {} bytes: {:?}",
            stopped.done_bytes, stopped.problem
        );
        assert_eq!((stopped.phase, stopped.problem), (Phase::Missing, None));

        chat.download();
        let (ready, took) = wait(&|s| !matches!(s.phase, Phase::Downloading | Phase::Checking));
        println!("downloaded and checked in {took:?}");
        assert_eq!((ready.phase, ready.problem), (Phase::Ready, None));

        chat.ask(&Question {
            system: "You explain security alerts in one short sentence.".into(),
            user: "A program renamed 2,000 of my photos to .locked. Is it ransomware?".into(),
        });
        wait(&|s| !s.answer.text.is_empty() || !s.answer.running);
        let (answered, took) = wait(&|s| !s.answer.running);
        println!(
            "answered in {took:?} after the first word: {}",
            answered.answer.text
        );
        assert_eq!(answered.problem, None);
        assert!(answered.answer.text.to_lowercase().contains("ransomware"));

        // The same model as the AI guard's investigator.
        let choice = investigator::Choice::usual(investigator::Provider::BuiltIn);
        for question in &investigator::exam::QUESTIONS {
            let model = investigator::Model {
                http: &investigator::http::Curl,
                helper: &chat,
                choice: &choice,
                key: "",
            };
            let start = Instant::now();
            let time = Duration::from_secs(600);
            let verdict = investigator::exam::answer(&model, question, time).unwrap();
            println!(
                "{} after {:?}: {verdict:?}",
                question.title,
                start.elapsed()
            );
            assert!(investigator::exam::is_right(question, verdict.verdict));
        }
        fs::remove_dir_all(folder).unwrap();
    }
}
