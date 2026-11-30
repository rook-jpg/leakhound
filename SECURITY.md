# Security policy

## Reporting a vulnerability

Open a private security advisory through the GitHub Security tab of this
repository, or email the maintainer listed on the profile. Please do not open a
public issue for a vulnerability.

Include the rule id or code path involved, a minimal reproduction, and the
version from `leakhound --version`.

Expect an acknowledgement within a few days.

## Scope

`leakhound` reads files locally and never sends anything over the network. The
things worth reporting are:

- A pattern that misses an obvious credential format (a false negative).
- A pattern that fires on ordinary code often enough to be unusable (a false
  positive).
- Any path where a full secret is printed when redaction should have applied.
- Any path where a scanned file is written to, rather than read.
- Any way `--git-history` could execute code from the scanned repository.

## Supported versions

The latest minor release on `main`.
