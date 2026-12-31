//! API keys, kept in Windows Credential Manager under the person's account.
//!
//! A key is never written to a file, never sent to the web page that draws the
//! window, and never logged.

use crate::provider::Provider;

pub trait KeyStore: Send + Sync {
    fn load(&self, provider: Provider) -> Option<String>;
    fn save(&self, provider: Provider, key: &str) -> Result<(), String>;
    fn remove(&self, provider: Provider) -> Result<(), String>;
}

/// Keys go into a web header, so anything else is a slip while pasting.
pub fn looks_like_a_key(key: &str) -> bool {
    (16..=512).contains(&key.len()) && key.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Keeps keys until the program ends. For tests and for builds without Windows.
#[derive(Default)]
pub struct Memory(std::sync::Mutex<std::collections::HashMap<Provider, String>>);

impl Memory {
    fn keys(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<Provider, String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl KeyStore for Memory {
    fn load(&self, provider: Provider) -> Option<String> {
        self.keys().get(&provider).cloned()
    }

    fn save(&self, provider: Provider, key: &str) -> Result<(), String> {
        self.keys().insert(provider, key.to_string());
        Ok(())
    }

    fn remove(&self, provider: Provider) -> Result<(), String> {
        self.keys().remove(&provider);
        Ok(())
    }
}

/// The place to keep keys on this PC.
pub fn for_this_pc() -> Box<dyn KeyStore> {
    #[cfg(windows)]
    return Box::new(windows::CredentialManager);
    #[cfg(not(windows))]
    Box::new(Memory::default())
}

#[cfg(windows)]
mod windows {
    use super::*;
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };

    pub(super) struct CredentialManager;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn name(provider: Provider) -> Vec<u16> {
        wide(&format!("403 AI guard/{}", provider.id()))
    }

    impl KeyStore for CredentialManager {
        fn load(&self, provider: Provider) -> Option<String> {
            let name = name(provider);
            let mut found: *mut CREDENTIALW = std::ptr::null_mut();
            // SAFETY: the name ends with zero, and Windows fills `found` only
            // when it returns success.
            unsafe {
                if CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) == 0
                    || found.is_null()
                {
                    return None;
                }
                let bytes = if (*found).CredentialBlob.is_null() {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(
                        (*found).CredentialBlob,
                        (*found).CredentialBlobSize as usize,
                    )
                    .to_vec()
                };
                CredFree(found.cast());
                String::from_utf8(bytes).ok().filter(|key| !key.is_empty())
            }
        }

        fn save(&self, provider: Provider, key: &str) -> Result<(), String> {
            let mut name = name(provider);
            let mut user = wide("API key");
            let mut blob = key.as_bytes().to_vec();
            // SAFETY: all zero is a valid empty credential, and the buffers
            // live until the call returns.
            let saved = unsafe {
                let mut credential: CREDENTIALW = std::mem::zeroed();
                credential.Type = CRED_TYPE_GENERIC;
                credential.TargetName = name.as_mut_ptr();
                credential.UserName = user.as_mut_ptr();
                credential.CredentialBlobSize = blob.len() as u32;
                credential.CredentialBlob = blob.as_mut_ptr();
                credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
                CredWriteW(&credential, 0)
            };
            if saved == 0 {
                return Err("Windows could not save the key".into());
            }
            Ok(())
        }

        fn remove(&self, provider: Provider) -> Result<(), String> {
            // SAFETY: the name ends with zero.
            unsafe { CredDeleteW(name(provider).as_ptr(), CRED_TYPE_GENERIC, 0) };
            match self.load(provider) {
                None => Ok(()),
                Some(_) => Err("Windows could not delete the key".into()),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_key_can_be_saved_read_and_removed() {
            let keys = CredentialManager;
            let before = keys.load(Provider::Muse);
            assert_eq!(before, None, "the test PC already has a key");
            keys.save(Provider::Muse, "sk-test-0123456789").unwrap();
            assert_eq!(
                keys.load(Provider::Muse).as_deref(),
                Some("sk-test-0123456789")
            );
            keys.remove(Provider::Muse).unwrap();
            assert_eq!(keys.load(Provider::Muse), None);
        }
    }
}
