//! Boundary for the secret values a worker launch needs.
//!
//! Secrets reach the adapter through this trait rather than through a direct
//! read of the process environment, so the value source is an explicit
//! dependency of the adapter instead of global mutable state.

use std::env;

/// Source of the provider secrets one launch may attach.
///
/// A lookup name is the full environment-contract name, `CLOUDECK_SECRET_`
/// followed by the exact secret binding, so every implementation agrees on the
/// same names.
pub trait SecretSource: Send + Sync {
    /// Returns the raw secret value bound to one exact lookup name.
    ///
    /// An implementation returns the value unchanged. The adapter owns every
    /// rule about the shape of that value.
    fn secret(&self, environment_name: &str) -> Option<String>;
}

/// Secret source backed by the adapter process environment.
///
/// This is the deployed source: an operator supplies `CLOUDECK_SECRET_<binding>`
/// in the unit's environment file, and no secret can arrive through a request.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvSecretSource;

impl SecretSource for EnvSecretSource {
    fn secret(&self, environment_name: &str) -> Option<String> {
        env::var(environment_name).ok()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::SecretSource;

    struct MapSource(BTreeMap<String, String>);

    impl SecretSource for MapSource {
        fn secret(&self, environment_name: &str) -> Option<String> {
            self.0.get(environment_name).cloned()
        }
    }

    #[test]
    fn a_secret_source_answers_by_the_exact_lookup_name() {
        let source = MapSource(BTreeMap::from([(
            "CLOUDECK_SECRET_HF_TOKEN".to_owned(),
            "value".to_owned(),
        )]));

        assert_eq!(
            source.secret("CLOUDECK_SECRET_HF_TOKEN").as_deref(),
            Some("value")
        );
        assert_eq!(source.secret("HF_TOKEN"), None);
    }
}
