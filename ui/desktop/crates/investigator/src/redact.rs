//! Takes private words out of evidence before it goes to a hosted model.
//!
//! This is a best effort. It knows the account name, the PC's name and common
//! ways to write a password in a command. The names are put back in the answer.

const COMPUTER: &str = "[pc]";
const SECRET: &str = "[secret]";

/// What a secret usually follows. A space, `=` or `:` comes after it.
const SECRET_NAMES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "accesskey",
    "access_key",
    "bearer",
];

/// Each account gets its own word, so that the right name can be put back.
fn person_word(index: usize) -> String {
    match index {
        0 => "[person]".to_string(),
        _ => format!("[person {}]", index + 1),
    }
}

#[derive(Debug, Default)]
pub struct Redactor {
    people: Vec<String>,
    computer: Option<String>,
    on: bool,
}

impl Redactor {
    /// Changes nothing. For models that run on this PC.
    pub fn off() -> Self {
        Self::default()
    }

    pub fn new(person: Option<String>, computer: Option<String>) -> Self {
        // Replacing a very short name would hit ordinary words.
        let long = |name: &String| name.chars().count() >= 3;
        Self {
            people: person.into_iter().filter(long).collect(),
            computer: computer.filter(long),
            on: true,
        }
    }

    pub fn hide(&mut self, text: &str) -> String {
        if !self.on {
            return text.to_string();
        }
        self.learn_people(text);
        let mut hidden = hide_secrets(text);
        for (index, person) in self.people.iter().enumerate() {
            hidden = replace(&hidden, person, &person_word(index));
        }
        if let Some(computer) = &self.computer {
            hidden = replace(&hidden, computer, COMPUTER);
        }
        hidden
    }

    /// Puts names back, so that a rule fits this PC and the person can read it.
    pub fn show(&self, text: &str) -> String {
        let mut shown = text.to_string();
        for (index, person) in self.people.iter().enumerate() {
            shown = shown.replace(&person_word(index), person);
        }
        if let Some(computer) = &self.computer {
            shown = shown.replace(COMPUTER, computer);
        }
        shown
    }

    /// Folder names below `C:\Users` are account names.
    fn learn_people(&mut self, text: &str) {
        let lower = text.to_ascii_lowercase().replace('/', "\\");
        for (at, start) in lower.match_indices("\\users\\") {
            let name = &text[at + start.len()..];
            let name = name.split(['\\', '/', '"', '\'']).next().unwrap_or("");
            let shared = ["public", "default", "all users", "defaultappool"];
            if (3..=40).contains(&name.chars().count())
                && !shared.contains(&name.to_ascii_lowercase().as_str())
                && !self
                    .people
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(name))
            {
                self.people.push(name.to_string());
            }
        }
    }
}

/// Replaces whole words, whatever their case.
fn replace(text: &str, word: &str, with: &str) -> String {
    let (lower, word) = (text.to_ascii_lowercase(), word.to_ascii_lowercase());
    let mut result = String::with_capacity(text.len());
    let mut done = 0;
    for (at, found) in lower.match_indices(&word) {
        let end = at + found.len();
        let part_of_word = |ch: Option<char>| ch.is_some_and(char::is_alphanumeric);
        if part_of_word(text[..at].chars().next_back()) || part_of_word(text[end..].chars().next())
        {
            continue;
        }
        result.push_str(&text[done..at]);
        result.push_str(with);
        done = end;
    }
    result.push_str(&text[done..]);
    result
}

fn hide_secrets(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = next_secret(rest) {
        result.push_str(before);
        result.push_str(SECRET);
        rest = after;
    }
    result.push_str(rest);
    // https://name:secret@address
    if let Some((before, after)) = result.split_once("://") {
        let address = after.split(['/', ' ', '"']).next().unwrap_or("");
        if let Some((login, _)) = address.rsplit_once('@') {
            return format!("{before}://{SECRET}{}", &after[login.len()..]);
        }
    }
    result
}

/// The text up to the next secret, and the text after it.
fn next_secret(text: &str) -> Option<(&str, &str)> {
    let lower = text.to_ascii_lowercase();
    let mut names: Vec<usize> = SECRET_NAMES
        .iter()
        .flat_map(|name| {
            lower
                .match_indices(name)
                .map(|(at, found)| at + found.len())
        })
        .collect();
    names.sort_unstable();
    for end in names {
        let mark = text[end..].trim_start_matches(['"', '\'']);
        let Some(value) = mark.strip_prefix([' ', '=', ':']) else {
            continue;
        };
        let value = value.trim_start_matches([' ', '"', '\'', '=', ':']);
        let length = value
            .find([' ', '"', '\'', ';', '&', ','])
            .unwrap_or(value.len());
        // Another word follows, as in "password -Force" or "token (none)".
        if length < 3 || value.starts_with(['-', '/', '(', '[', '$', '%']) {
            continue;
        }
        let start = text.len() - value.len();
        return Some((&text[..start], &text[start + length..]));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_hidden_and_put_back() {
        let mut names = Redactor::new(Some("Kim Vale".into()), Some("KIMS-PC".into()));
        let text = r"C:\Users\kimv\AppData\x.exe --host kims-pc --by KIM VALE, kimvx";
        let hidden = names.hide(text);
        assert_eq!(
            hidden,
            r"C:\Users\[person 2]\AppData\x.exe --host [pc] --by [person], kimvx"
        );
        assert_eq!(names.show(r"\Users\[person 2]\"), r"\Users\kimv\");
        let mut one = Redactor::new(None, None);
        assert_eq!(one.hide(r"c:/users/Zoë K/a"), "c:/users/[person]/a");
        assert_eq!(one.show(r"\Users\[person]\a"), r"\Users\Zoë K\a");
        assert_eq!(one.hide(r"C:\Users\Public\a.exe"), r"C:\Users\Public\a.exe");
    }

    #[test]
    fn passwords_are_hidden() {
        let mut names = Redactor::new(None, None);
        for (text, expected) in [
            (
                "net use z: --password hunter22 /y",
                "net use z: --password [secret] /y",
            ),
            ("x /PWD:hunter22;Server=1", "x /PWD:[secret];Server=1"),
            (
                r#"curl -H "Authorization: Bearer abc.def""#,
                r#"curl -H "Authorization: Bearer [secret]""#,
            ),
            (
                "a token=abc123 secret='xyz9'",
                "a token=[secret] secret='[secret]'",
            ),
            (
                "git clone https://me:pw12@host.example/x",
                "git clone https://[secret]@host.example/x",
            ),
            ("Set-Password -Force", "Set-Password -Force"),
            ("notepad passwords.txt", "notepad passwords.txt"),
        ] {
            assert_eq!(names.hide(text), expected);
        }
    }

    #[test]
    fn local_models_see_everything() {
        let text = r"C:\Users\kimv\x.exe password=hunter22";
        assert_eq!(Redactor::off().hide(text), text);
    }
}
