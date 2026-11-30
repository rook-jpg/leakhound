# leakhound

**Offline secret scanner for your source tree and your git history.** Pure Python
standard library, zero dependencies, one command that behaves the same on
macOS, Windows, Kali Linux and Android.

```
$ leakhound
HIGH (2)
  github-token  src/config.py:5:11
      GitHub token
      ghp_**********************************Qo
  file-dotenv  .env
      Environment file committed
      .env

2 finding(s): 2 high, 0 medium, 0 low
scanned 41 file(s), 96.3 KiB
```

[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20Android-lightgrey)](#install)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](#why-no-dependencies)

---

## Why another secret scanner

Because the usual ones are awkward exactly where you need them most.

`leakhound` is one Python file tree that imports nothing outside the standard
library. That means it runs on the machine you are already on, including your
phone, without a compiler, a Docker image, a Node runtime, or a Go binary you
have to rebuild for a different CPU. It has 39 detection rules, an entropy sweep
for keys nobody wrote a pattern for, a git history mode, and it emits SARIF so
GitHub can annotate the pull request that introduced the leak.

It is also a small enough codebase to read in one sitting, which matters when
the tool is deciding whether your production key is sitting in a commit.

## Install

Nothing to install if you already have Python 3.8 or newer:

```bash
git clone https://github.com/rook-jpg/leakhound.git
cd leakhound
python3 -m leakhound --help
```

Install it as a command, per platform.

### macOS

```bash
# Homebrew Python is fine; the system python3 works too.
brew install python          # only if you have no python3 at all
python3 -m pip install --user git+https://github.com/rook-jpg/leakhound.git
leakhound --version
```

If `leakhound` is not found afterwards, add the user bin directory to your PATH:

```bash
echo 'export PATH="$HOME/Library/Python/3.11/bin:$PATH"' >> ~/.zshrc
```

Use `--exclude` for noisy system trees if you scan your home directory:

```bash
leakhound ~ --exclude "Library/*" --exclude "*/node_modules/*"
```

### Kali Linux and any Debian or Ubuntu box

Kali ships Python 3, so the venv route is the tidiest:

```bash
sudo apt update && sudo apt install -y python3 python3-venv git
python3 -m venv ~/.venvs/leakhound
~/.venvs/leakhound/bin/pip install git+https://github.com/rook-jpg/leakhound.git
~/.venvs/leakhound/bin/leakhound --version
```

Or use `pipx` so the command lands on your PATH without activating anything:

```bash
sudo apt install -y pipx && pipx ensurepath
pipx install git+https://github.com/rook-jpg/leakhound.git
leakhound ~/engagements --git-history
```

Works the same on Parrot, Ubuntu, Debian, Fedora and Arch.

### Windows

PowerShell or Command Prompt, no administrator rights needed:

```powershell
py -m pip install --user git+https://github.com/rook-jpg/leakhound.git
py -m leakhound --version
```

If the `leakhound.exe` shim is not on your PATH, run it as a module, which always
works:

```powershell
py -m leakhound C:\Users\you\code
```

Colour is enabled automatically in Windows Terminal. To force it in an older
console, set `FORCE_COLOR=1`.

### Android (Termux)

This is the reason the project is dependency free. Install Termux from F-Droid
(the Play Store build is deprecated), then:

```bash
pkg update && pkg install -y python git
pip install git+https://github.com/rook-jpg/leakhound.git
leakhound --version
```

Termux cannot read shared storage until you grant it:

```bash
termux-setup-storage
```

After that your projects are under `~/storage/shared`:

```bash
leakhound ~/storage/shared/Projects --git-history
```

Practical notes for the phone:

- Scanning a repository is CPU light, but a full `--git-history` run on a large
  repo will warm the device. Start without it.
- Keep the output short with `--max-findings 20`.
- Termux keeps working with the screen off, but Android may freeze it in the
  background. Run long scans with the terminal open.
- Everything is local. No network call is made at any point, which is what makes
  running a scanner on a phone defensible in the first place.

## Usage

```bash
leakhound                          # scan the current directory
leakhound src/ config/             # scan specific paths
leakhound --git-history            # also scan every commit reachable from HEAD
leakhound -f json -o report.json   # machine readable report to a file
leakhound -f sarif -o out.sarif    # SARIF for GitHub code scanning
leakhound --fail-on medium         # tighten the gate
leakhound --list-rules             # show all 39 rules and exit
```

### Options

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `paths` | `.` | Files or directories to scan |
| `-f, --format` | `text` | `text`, `json` or `sarif` |
| `-o, --output` | stdout | Write the report to a file |
| `--fail-on` | `high` | Lowest confidence that makes the run exit 1 |
| `--min-confidence` | `low` | Lowest confidence to report at all |
| `--git-history` | off | Scan added lines in every commit |
| `--max-file-size` | `2000000` | Skip larger files, in bytes |
| `--exclude` | none | Skip matching globs, repeatable |
| `--rule` | all | Run only these rule ids, repeatable |
| `--no-entropy` | off | Disable the generic high entropy sweep |
| `--no-ignore-file` | off | Ignore `.leakhoundignore` |
| `--no-redact` | off | Print full secrets instead of masking them |
| `--max-findings` | `50` | Rows shown in text output, `0` for all |
| `--max-history-lines` | `400000` | Cap the git history scan |
| `--quiet` | off | Print nothing, rely on the exit code |

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Nothing at or above `--fail-on` |
| `1` | Findings at or above `--fail-on` |
| `2` | An error stopped the scan, for example a missing path |

### Secrets are masked by default

Output shows `ghp_**********************************Qo`. That is deliberate: CI logs are
readable by anyone with repository access, so a scanner that prints the key it
found turns one leak into two. Use `--no-redact` only on your own machine.

## Wire it into CI

GitHub Actions, with the findings annotated on the pull request:

```yaml
name: secrets

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  leakhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # needed for --git-history
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/rook-jpg/leakhound.git
      - run: leakhound --git-history -f sarif -o leakhound.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: leakhound.sarif
```

`fetch-depth: 0` matters. The default shallow checkout gives `--git-history`
nothing to read.

As a pre-commit hook, in `.git/hooks/pre-commit`:

```bash
#!/bin/sh
leakhound . --fail-on high --quiet || {
  echo "leakhound blocked this commit; run 'leakhound .' to see why"
  exit 1
}
```

## Rules

39 rules across three confidence bands.

`high` is a credential that is almost certainly live: an unforgeable provider
format or a private key. `medium` is very likely real but occasionally appears in
documentation. `low` needs a human to look.

| Rule | Confidence | Detects |
| :--- | :--- | :--- |
| `aws-access-key-id` | high | AWS access key ID |
| `aws-secret-access-key` | high | AWS secret access key |
| `aws-session-token` | high | AWS session token |
| `google-api-key` | high | Google API key |
| `google-oauth-client-secret` | high | Google OAuth client secret |
| `azure-storage-account-key` | high | Azure storage account key |
| `digitalocean-token` | high | DigitalOcean personal access token |
| `cloudflare-api-token` | medium | Cloudflare API token |
| `github-token` | high | GitHub token |
| `github-fine-grained-token` | high | GitHub fine-grained personal access token |
| `gitlab-token` | high | GitLab personal access token |
| `npm-token` | high | npm access token |
| `pypi-token` | high | PyPI upload token |
| `sonarqube-token` | medium | SonarQube token |
| `stripe-secret-key` | high | Stripe secret or restricted key |
| `sendgrid-api-key` | high | SendGrid API key |
| `twilio-api-key` | medium | Twilio API key |
| `slack-token` | high | Slack token |
| `slack-webhook` | high | Slack incoming webhook URL |
| `discord-webhook` | high | Discord webhook URL |
| `discord-bot-token` | medium | Discord bot token |
| `telegram-bot-token` | high | Telegram bot token |
| `openai-api-key` | medium | OpenAI API key |
| `anthropic-api-key` | high | Anthropic API key |
| `huggingface-token` | high | Hugging Face access token |
| `hashicorp-vault-token` | high | HashiCorp Vault token |
| `heroku-api-key` | medium | Heroku API key |
| `private-key-block` | high | Private key block |
| `pgp-private-key-block` | high | PGP private key block |
| `jwt` | medium | JSON Web Token |
| `basic-auth-url` | medium | Credentials embedded in a URL |
| `database-url-with-password` | medium | Database connection string with a password |
| `generic-secret-assignment` | low | Hardcoded credential assignment |
| `generic-secret-assignment-unquoted` | low | Hardcoded credential assignment |
| `file-dotenv` | high | Environment file committed (filename) |
| `file-ssh-private-key` | high | SSH private key committed (filename) |
| `file-pkcs12-bundle` | high | PKCS#12 / PFX bundle committed (filename) |
| `file-netrc` | medium | Credential store file committed (filename) |
| `file-service-account` | medium | Service account credentials file committed (filename) |

On top of the rules there is a `high-entropy-string` sweep. It only looks at
values in a credential position, a quoted literal or the right hand side of an
assignment, and it requires the value to mix lower case, upper case and digits.
Scanning every long token instead makes documentation and URLs unbearable, which
is how scanners get switched off.

Values that are obviously placeholders are skipped: `your_api_key_here`,
`changeme`, `AKIAIOSFODNN7EXAMPLE`, `<insert-token>`, `process.env.API_KEY`,
`${TOKEN}` and friends.

## Ignoring things

Put a `.leakhoundignore` in the directory you scan. Globs, one per line, `#` for
comments:

```gitignore
fixtures/
*.lock
docs/examples/**
```

Ignore a single line inline:

```python
DEMO_TOKEN = "ghp_..."  # leakhound:ignore
```

Skip a directory from the command line:

```bash
leakhound . --exclude vendor --exclude "*.min.js"
```

These directories are always skipped: `.git`, `node_modules`, `venv`, `.venv`,
`dist`, `build`, `target`, `__pycache__`, `.terraform`, `.gradle`, `vendor`,
`Pods` and similar. Binary files and anything above `--max-file-size` are not
read.

## When it finds something

Order matters. A secret that reached a remote is compromised the moment it did.

1. **Rotate the credential first.** Not delete, rotate. Assume it was read.
2. Remove it from the working tree and load it from the environment or a secret
   manager instead.
3. If it is in history, rewriting is the only way to remove it:
   ```bash
   git filter-repo --path path/to/file --invert-paths
   ```
   or `bfg --delete-files path/to/file`. Then force push and tell collaborators
   to re-clone. Rotation is still step one, because mirrors and forks exist.
4. Add the path to `.gitignore` and to `.leakhoundignore` if the file is meant to
   stay local.

## Why no dependencies

Every dependency is something that can fail to install on Termux, or on a
Windows box without a C compiler, or on a Kali image with an old pip. `leakhound`
imports only `argparse`, `dataclasses`, `fnmatch`, `json`, `math`, `os`, `re`,
`shutil`, `subprocess` and `sys`. If `python3 -m leakhound` runs, everything
works.

## Limits, stated honestly

- **Regex and entropy, not verification.** It does not call provider APIs to test
  whether a key is live. A finding is a strong hint, not proof.
- **False positives exist.** Documentation examples, test fixtures and
  deliberately fake keys show up. That is what `--fail-on high`,
  `.leakhoundignore` and the confidence bands are for.
- **False negatives exist.** A secret split across variables, encoded, or in a
  binary blob will be missed. This finds the common accidents, not a determined
  attacker.
- **`--git-history` reads added lines only.** It does not scan deleted blobs that
  were never added, and a very large history is capped by `--max-history-lines`.
- **Not a replacement for server side scanning.** Use it as the fast local and CI
  layer, and keep GitHub secret scanning or your platform equivalent switched on.

## Development

```bash
git clone https://github.com/rook-jpg/leakhound.git
cd leakhound
python3 -m unittest discover -s tests -t . -v
```

104 tests, standard library `unittest`, no pytest needed, so the suite runs on
Termux too.

The pipeline in `ci/github-actions-ci.yml` covers Ubuntu, macOS and Windows on
Python 3.8 through 3.13, plus a job that scans this repository with itself. Copy
it to `.github/workflows/ci.yml` to switch it on.

Layout:

```
leakhound/
  cli.py       argument parsing, exit codes
  rules.py     the 39 detection rules
  entropy.py   Shannon entropy, placeholder detection, redaction
  scanner.py   walking, ignoring, dedupe, git history
  report.py    text, JSON and SARIF renderers
tests/
```

## License

MIT. See [LICENSE](LICENSE).

Built to pair with [CVE-gate](https://github.com/rook-jpg/CVE-gate): CVE-gate
watches your dependencies, leakhound watches your own code.
