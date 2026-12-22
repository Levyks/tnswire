//! Per-user backend credentials.
//!
//! An Oracle client authenticates with a challenge/response: the password never
//! crosses the wire, only a proof derived from it. The server therefore has to
//! *already know* the password so it can (a) run the same derivation and verify
//! the client's proof, and (b) hand it to the backend factory to open the
//! backend connection with it.
//!
//! The model is a pre-declared list of `user -> password` pairs (from a
//! file, an env var, and/or repeated CLI flags). On login the server looks the
//! Oracle username up in that list (case-insensitively) and runs the challenge
//! with the matching password, so an Oracle client logs in with the *same*
//! credentials it would use for the backend directly. A user absent from the
//! list falls back to the optional shared fallback password, and is rejected
//! with ORA-01017 otherwise.

use std::collections::HashMap;

/// Pre-derived O5LOGON password verifiers (11g MD5/SHA1 and 12c PBKDF2-SHA512).
///
/// Allows challenge/response verification without storing or exposing the
/// plaintext password.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordVerifier {
    /// Oracle 11g salt (`vfr_data`).
    pub salt_11g: [u8; 16],
    /// Oracle 11g AES-192 key: `SHA1(password || salt_11g) || [0; 4]`.
    pub hash_11g: [u8; 24],
    /// Oracle 12c salt (`vfr_data`).
    pub salt_12c: [u8; 16],
    /// Oracle 12c PBKDF2 iteration count (`vgen_count`).
    pub rounds_12c: u32,
    /// Oracle 12c PBKDF2-SHA512 speedy key (`64` bytes).
    pub key_12c: [u8; 64],
}

impl std::fmt::Debug for PasswordVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordVerifier")
            .field("salt_11g", &"<redacted>")
            .field("hash_11g", &"<redacted>")
            .field("salt_12c", &"<redacted>")
            .field("rounds_12c", &self.rounds_12c)
            .field("key_12c", &"<redacted>")
            .finish()
    }
}

/// Secret material resolved for one authenticating Oracle user.
#[derive(Clone)]
pub enum AuthSecret {
    Password(String),
    Verifier(PasswordVerifier),
}

impl std::fmt::Debug for AuthSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password(_) => f.write_str("AuthSecret::Password(<redacted>)"),
            Self::Verifier(v) => f.debug_tuple("AuthSecret::Verifier").field(v).finish(),
        }
    }
}

/// Opaque evidence a [`CredentialSource`] attaches to the secret it resolved.
///
/// The server never looks inside it. It travels unchanged from the credential
/// lookup, through the challenge/response, to [`crate::LoginContext::proof`],
/// so the backend factory opens the session for exactly the identity whose
/// secret was verified instead of looking the user name up a second time.
#[derive(Clone)]
pub struct AuthProof(std::sync::Arc<dyn std::any::Any + Send + Sync>);

impl AuthProof {
    /// Wrap `evidence`.
    pub fn new<T: std::any::Any + Send + Sync>(evidence: T) -> Self {
        Self(std::sync::Arc::new(evidence))
    }

    /// The evidence, if it is a `T`.
    pub fn downcast_ref<T: std::any::Any>(&self) -> Option<&T> {
        self.0.downcast_ref::<T>()
    }
}

impl std::fmt::Debug for AuthProof {
    /// The evidence may hold credential material; it never prints.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthProof(<opaque>)")
    }
}

/// `127.0.0.0/8` or exactly `::1`. A wildcard (`0.0.0.0`, `::`,
/// `::ffff:0.0.0.0`), an external address and every IPv4-mapped IPv6 address
/// (even `::ffff:127.0.0.1`, which a dual-stack socket serves to the network)
/// are not literal loopback. The embedding crate applies the same rule to its
/// own listener policy.
pub fn is_literal_loopback(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::LOCALHOST,
    }
}

/// A check the credential source runs on the plaintext password once the
/// wire layer has recovered it from the client's `AUTH_PASSWORD` and proved it
/// against the resolved secret. It lets the source verify the password against
/// its own record and answer with the proof that identifies exactly what it
/// verified. The wire layer never logs or keeps the password and overwrites
/// its copy right after the call; implementations must do the same.
pub trait PasswordVerification: Send + Sync {
    /// The proof for `password`, or `None` to reject the login (ORA-01017).
    fn verify(&self, password: &[u8]) -> Option<AuthProof>;
}

/// A resolved secret together with the evidence of whose secret it is.
#[derive(Clone)]
pub struct ResolvedAuth {
    pub secret: AuthSecret,
    /// Evidence handed to the backend as is. Replaced by the answer of
    /// `verification` when there is one.
    pub proof: Option<AuthProof>,
    /// Checked against the recovered plaintext password after the challenge
    /// succeeded; its answer becomes [`crate::LoginContext::proof`].
    pub verification: Option<std::sync::Arc<dyn PasswordVerification>>,
}

impl std::fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedAuth")
            .field("secret", &self.secret)
            .field("proof", &self.proof)
            .field(
                "verification",
                &self.verification.as_ref().map(|_| "<callback>"),
            )
            .finish()
    }
}

/// Credential lookup boundary used by the server during login.
///
/// Oracle authentication is challenge/response: the password never crosses
/// the wire, so the server must hold either the password or pre-derived
/// O5LOGON verifiers locally to verify the client's proof. Implement this trait
/// to look credentials up from wherever they live — a secret store, a file
/// watcher, a database catalog. The blanket implementation on [`Credentials`]
/// covers the common static-store case.
///
/// Implementations must be cheap and non-blocking: the lookup runs on the
/// session task inside the login handshake.
pub trait CredentialSource: Send + Sync {
    /// The password to run the login challenge with, or `None` to reject the
    /// login with ORA-01017. Lookup should treat the username
    /// case-insensitively (Oracle folds unquoted usernames).
    fn password_for(&self, user: &str) -> Option<String>;

    /// The secret (plaintext password or pre-derived verifiers) to run the
    /// login challenge with, or `None` to reject the login with ORA-01017.
    fn secret_for(&self, user: &str) -> Option<AuthSecret> {
        self.password_for(user).map(AuthSecret::Password)
    }

    /// [`CredentialSource::secret_for`] plus opaque evidence of the identity
    /// the secret belongs to. The server calls this one; the default carries
    /// no evidence. A source whose identity can change between the lookup and
    /// the backend open (a database catalog) overrides it and returns the
    /// secret and the evidence from one consistent read.
    fn resolve(&self, user: &str) -> Option<ResolvedAuth> {
        self.secret_for(user).map(|secret| ResolvedAuth {
            secret,
            proof: None,
            verification: None,
        })
    }

    /// Whether this source accepts a single shared password for every user —
    /// a development convenience that must never be reachable from outside
    /// loopback (W1.3). Default `false`: exotic sources opt in explicitly.
    fn is_development_fallback(&self) -> bool {
        false
    }
}

impl CredentialSource for Credentials {
    fn password_for(&self, user: &str) -> Option<String> {
        Credentials::password_for(self, user).map(str::to_owned)
    }

    fn is_development_fallback(&self) -> bool {
        self.fallback.is_some()
    }
}

#[derive(Clone, Default)]
pub struct Credentials {
    users: HashMap<String, String>,
    /// Applied to any user not named in `users`. `None` => unknown users are
    /// rejected.
    fallback: Option<String>,
}

impl std::fmt::Debug for Credentials {
    /// W1.3: a credential store never prints secrets — user names and the
    /// presence/shape of entries only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("users", &self.users.keys().collect::<Vec<_>>())
            .field("fallback", &self.fallback.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Credentials {
    /// A store where every user authenticates with `password` (the pre-list
    /// behaviour).
    pub fn with_fallback(password: impl Into<String>) -> Self {
        Self {
            users: HashMap::new(),
            fallback: Some(password.into()),
        }
    }

    pub fn set_fallback(&mut self, password: Option<String>) {
        self.fallback = password.filter(|p| !p.is_empty());
    }

    /// Register one `user -> password` pair. Later calls override earlier ones,
    /// so callers can layer file < env < CLI.
    pub fn insert(&mut self, user: impl AsRef<str>, password: impl Into<String>) {
        self.users
            .insert(user.as_ref().trim().to_ascii_lowercase(), password.into());
    }

    /// Parse `user:password` items (one per element) into the store.
    /// `user:pass:word` keeps everything after the first colon as the password.
    pub fn extend_pairs<I, S>(&mut self, items: I) -> Result<(), String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for item in items {
            let item = item.as_ref().trim();
            if item.is_empty() || item.starts_with('#') {
                continue;
            }
            let (user, password) = item
                .split_once(':')
                .ok_or_else(|| format!("credential {item:?} is not `user:password`"))?;
            if user.trim().is_empty() {
                return Err(format!("credential {item:?} has an empty user"));
            }
            self.insert(user, password);
        }
        Ok(())
    }

    /// Parse a comma-separated `user:pass,user:pass` string.
    pub fn extend_comma_list(&mut self, list: &str) -> Result<(), String> {
        self.extend_pairs(list.split(','))
    }

    /// Parse a file of `user:password` lines (`#` comments, blank lines ignored).
    pub fn extend_file(&mut self, path: &std::path::Path) -> Result<(), String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        self.extend_pairs(text.lines())
    }

    /// The password to run the login challenge / backend connection with, or
    /// `None` to reject the login.
    pub fn password_for(&self, user: &str) -> Option<&str> {
        self.users
            .get(&user.trim().to_ascii_lowercase())
            .map(String::as_str)
            .or(self.fallback.as_deref())
    }

    /// The named logins (lower case), sorted.
    pub fn users(&self) -> Vec<String> {
        let mut u: Vec<String> = self.users.keys().cloned().collect();
        u.sort();
        u
    }

    pub fn named_user_count(&self) -> usize {
        self.users.len()
    }

    pub fn has_fallback(&self) -> bool {
        self.fallback.is_some()
    }

    /// True when an unknown Oracle user would be rejected (no fallback password).
    pub fn rejects_unknown_users(&self) -> bool {
        self.fallback.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_is_case_insensitive_and_layered() {
        let mut c = Credentials::default();
        c.extend_file(std::path::Path::new("/nonexistent")).ok(); // tolerated by caller
        c.extend_comma_list("alice:a1, BOB:b1").unwrap();
        c.insert("alice", "a2"); // CLI overrides env
        assert_eq!(c.password_for("ALICE"), Some("a2"));
        assert_eq!(c.password_for("bob"), Some("b1"));
        assert_eq!(c.password_for("carol"), None);
        c.set_fallback(Some("wild".into()));
        assert_eq!(c.password_for("carol"), Some("wild"));
        c.set_fallback(Some(String::new()));
        assert_eq!(c.password_for("carol"), None);
    }

    #[test]
    fn rejects_malformed_pair() {
        let mut c = Credentials::default();
        assert!(c.extend_comma_list("noseparator").is_err());
        assert!(c.extend_comma_list(":emptyuser").is_err());
        c.extend_comma_list("u:p:w").unwrap();
        assert_eq!(c.password_for("u"), Some("p:w"));
    }

    #[test]
    fn default_store_has_no_shared_password_for_unknown_users() {
        let c = Credentials::default();
        assert!(c.rejects_unknown_users());
        assert_eq!(c.password_for("scott"), None);
        assert_eq!(c.password_for("postgres"), None);
        assert!(c.secret_for("scott").is_none());
    }

    #[test]
    fn verifier_and_secret_debug_redact_secrets() {
        let verifier = PasswordVerifier {
            salt_11g: [0xAA; 16],
            hash_11g: [0xBB; 24],
            salt_12c: [0xCC; 16],
            rounds_12c: 4096,
            key_12c: [0xDD; 64],
        };
        let v_dbg = format!("{verifier:?}");
        assert!(!v_dbg.contains("187"), "{v_dbg}");
        assert!(!v_dbg.contains("221"), "{v_dbg}");
        assert!(v_dbg.contains("4096"), "{v_dbg}");
        assert!(v_dbg.contains("<redacted>"), "{v_dbg}");

        let pw_secret = AuthSecret::Password("supersecret_pw".into());
        let pw_dbg = format!("{pw_secret:?}");
        assert!(!pw_dbg.contains("supersecret_pw"), "{pw_dbg}");
        assert!(pw_dbg.contains("<redacted>"), "{pw_dbg}");

        let v_secret = AuthSecret::Verifier(verifier);
        let vs_dbg = format!("{v_secret:?}");
        assert!(!vs_dbg.contains("221"), "{vs_dbg}");
        assert!(vs_dbg.contains("<redacted>"), "{vs_dbg}");
    }
}
