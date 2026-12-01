# Contributing

1. Fork and clone the repository
2. Install the Rust toolchain with `rustup` (Rust 1.99 or later)
3. Run the suite with `cargo test`
4. Run Clippy with `cargo clippy --all-targets -- -D warnings`
5. Format with `cargo fmt`

Pull requests should include tests for authentication, configuration, and failure-mode behavior whenever security boundaries change.
