# Changelog

## 0.3.1

- Upgraded to Blood 0.0.29: `blood pkg update` moved the official
  `crypto` dependency pin in `package.lock` from
  `refs/tags/v0.0.28` to `refs/tags/v0.0.29`.
- Documented the Blood 0.0.29 requirement in the README and the
  Blood snippet, and added a CI workflow that installs the pinned
  Blood 0.0.29 release (checksum-verified) and runs the test suite.
