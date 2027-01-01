# Contributing

Contributions are welcome, especially regression tests, better diagnostic
messages, certificate-path coverage, and verified policy updates.

1. Work on a branch and describe the change and its motivation.
2. Use synthetic data only. Never commit production certificate inventories,
   credentials, private keys or operational reports.
3. Run `python -m unittest discover -s tests -v`.
4. For policy changes, include an authoritative source, affected trust scope,
   effective date, uncertainty, and a regression test at the boundary.
5. For cryptographic changes, preserve the distinction between key
   algorithms, signature algorithms, valid signatures, and trusted paths.
6. Submit a small pull request with test results and limitations.

By contributing, you agree to license your contribution under the repository's MIT license.
