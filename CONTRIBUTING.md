# Contributing to Gate

Contributions, bug reports, and pull requests are welcome!

## Requirements

- Windows 10/11 x64
- Rust stable toolchain (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`)

## Before Opening a Pull Request

Run the full check suite:

```powershell
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --test-threads=1
cargo build --locked --release
.\target\release\gate.exe --check-catalogs
```

## Security Guidelines

- Never allow any MCP tool to modify local permissions, security profiles, or owner policy switches.
- Keep all new tool groups opt-in (off by default) with an accurate `Category` and `risk_tag()`.
- Never log bearer tokens, credentials, or raw absolute user paths in MCP error responses.
- Add unit tests for every new validation rule or tool contract.
