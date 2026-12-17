# Contributing

Thank you for checking our work. The most useful contribution is a failed reproduction or a mistake in a report.

- **Security issues** in `7typx-verify`, the signature format, the browser verifier, the R-002 harness or the site:
  report them privately, see `SECURITY.md`. Please do not open a public issue for them.
- **A mistake in a report, or a result you could not reproduce:** open an issue with the report and section, the
  command you ran, its output, and your environment (OS, Python, Rust). We correct publicly and keep the history.
- **Code changes:** open an issue first for anything larger than a small fix. Keep changes small, run the verifier
  tests before sending a pull request (`python -m pip install ./verify pytest && cd verify && python -m pytest -q`),
  and do not commit private keys, local paths or personal data.
- **Signed files:** the reports in `reports/` and the checkpoint in `verify/releases/` carry detached signatures.
  Do not edit them in a pull request; a changed byte makes the signature invalid. Corrections are published by the
  lab as a new signed version.

By contributing code you agree that it is published under the MIT licence; contributions to documents are
published under CC BY 4.0 (see `NOTICE`).
