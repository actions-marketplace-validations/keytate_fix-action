# Keytate Fix, self-hosted

Find weak and quantum-vulnerable cryptography in your repo, get a CycloneDX 1.6 CBOM, and apply safe fixes. Everything runs on your machine or your CI runner. No code leaves it.

This release is built from the Keytate Fix engine as it was on December 3, 2026. The hosted Keytate Fix app has changed since, so its findings and fixes can differ from this release's. The hosted app's measured accuracy is at [keytate.com/fix/accuracy](https://keytate.com/fix/accuracy); those numbers do not cover this release.

## 30-second quickstart

**In GitHub Actions.** Add `.github/workflows/keytate-fix.yml`:

```yaml
name: keytate-fix
on: [push, pull_request]
permissions:
  contents: read
  actions: read            # needed by the SARIF upload on private repos
  security-events: write   # findings appear under Security > Code scanning
jobs:
  crypto:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: keytate/fix-action@v0
        with:
          fail-on: broken    # fail the build on cryptography that is broken today
```

You get code-scanning alerts, a `keytate-cbom` artifact with the CBOM, SARIF and findings JSON, and a grade in the job summary. Private repositories need GitHub Code Security for the alerts; without it the upload is skipped with a warning and everything else still runs.

**On your machine.**

```sh
npx -y github:keytate/fix-action scan
```

This prints findings ranked by risk and writes `keytate-cbom.json`. Node 22 or later.

## Action inputs

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | Directory to scan. |
| `fail-on` | empty | Fail the job when a finding is at this tier or worse: `broken`, `exposed` or `quantum`. Empty never fails. |
| `sarif` | `true` | Upload findings to GitHub code scanning. Needs `security-events: write`; private repos also need `actions: read` and GitHub Code Security. If the upload fails the job continues and the SARIF file is still in the artifact. |
| `cbom-artifact` | `keytate-cbom` | Name of the artifact holding the CBOM, the SARIF file and the findings JSON. Empty to skip. |
| `pr` | `false` | Open or update fix pull requests with the workflow's token. Needs `license`. |
| `categories` | empty | Only these fix categories in PR mode, comma separated: `tls`, `pq-kex`, `weak-hash`, `weak-cipher`, `randomness`, `jwt`, `rsa-key-size`. Empty means all. |
| `license` | empty | Keytate Fix license key (`KFX1...`). PR mode only. Store it as a secret. |
| `token` | `${{ github.token }}` | Token for PR mode. The workflow's `GITHUB_TOKEN` is enough with `contents`, `pull-requests` and `issues` write. |

## Action outputs

| Output | What it holds |
| --- | --- |
| `grade` | Repository grade, `A` to `F`. |
| `findings` | Number of findings that are not informational. |
| `sarif-file` | Path to the SARIF 2.1.0 file on the runner. |
| `cbom-file` | Path to the CycloneDX 1.6 CBOM on the runner. |

```yaml
- id: keytate
  uses: keytate/fix-action@v0
- run: echo "Grade ${{ steps.keytate.outputs.grade }}, ${{ steps.keytate.outputs.findings }} findings"
```

## Commands

| Command | What it does | License |
| --- | --- | --- |
| `keytate-fix scan [path]` | Ranks findings, writes the CBOM, and optionally SARIF (`--sarif`) and a Markdown summary (`--summary`) | Free |
| `keytate-fix fix [path]` | Applies the codemods to your working tree, with compatibility paths for existing data. Each change is parsed and re-scanned first; one that fails either check is left out and listed as needing a human. Never commits; review with `git diff`. `--report fixes.md` writes each fix's Data migration notes | Required |
| `keytate-fix pr` | Opens or updates one pull request per fix category with `GITHUB_TOKEN`. Never merges | Required |
| `keytate-fix license [key]` | Shows what a key unlocks | Free |

`--fail-on broken|exposed|quantum` gates CI. Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` error, `3` license missing or invalid.

## Fix pull requests from your own CI

```yaml
permissions:
  contents: write
  pull-requests: write
  issues: write
  actions: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: keytate/fix-action@v0
    with:
      pr: true
      license: ${{ secrets.KEYTATE_FIX_LICENSE }}
```

PR mode uses the workflow's own token, on the default branch. Each format-changing PR opens with a Data migration section explaining how existing ciphertexts, signatures and keys keep working.

## License keys

Scanning and the CBOM are free. `fix` and `pr` need a key. Keys are checked offline against a public key built into the CLI: there is no network call and no phone-home.

A key is one line, `KFX1.<payload>.<signature>`:

- `payload` is base64url JSON: `{"v":1,"id":"lic_…","sub":"Acme Inc","owners":["acme"],"features":["fix","pr"],"iat":"2026-12-04","exp":"2027-12-04"}`
  - `owners`: the GitHub users or orgs whose repositories the key covers (`"*"` for any).
  - `features`: what it unlocks.
  - `exp`: the last valid day, in UTC.
- `signature` is the base64url Ed25519 signature of `KFX1.<payload>`.

Pass the key as `KEYTATE_FIX_LICENSE` or `--license`. In Actions, store it as a secret.

## Privacy

- `scan` and `fix` make no network calls.
- `pr` talks only to the GitHub API, with your token.
- The SARIF upload and the CBOM artifact stay in your GitHub account.

## License

Scanning and the CBOM are free for any use. `fix` and `pr` need a license key. Full terms in [LICENSE](LICENSE).
