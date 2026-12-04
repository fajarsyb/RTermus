//! RustTerm Core — headless, cross-platform remote computing & network toolbox engine.

pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_crate_version() {
        assert_eq!(crate_version(), "0.1.0");
    }
}
