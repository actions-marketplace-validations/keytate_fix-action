# Releasing

How `keytate/fix-action` goes public and how versions are tagged. Written 2026-12-07, before the repository is public. Nothing here has been run yet.

## Versions and tags

- Every release gets an immutable tag `v0.MINOR.PATCH`, starting at `v0.1.0`, and a GitHub release from that tag.
- `v0` is a moving tag that always points at the latest `v0.x.y`. The README pins `keytate/fix-action@v0`, so users get fixes without editing their workflow.
- `package.json` `version` matches the immutable tag (`0.1.0` for `v0.1.0`).
- `dist/keytate-fix.mjs` is built from a named commit of the keytate-fix repo. The commit message says which (`Rebuild from mvarley07/keytate-fix@<sha>`).
- A breaking change to inputs, outputs or exit codes waits for `v1`. `v0` never moves to a commit that breaks a pinned workflow.
- Turn on **Settings > General > Releases > Enable release immutability** before the first release, so a published `v0.x.y` cannot be changed.

### First release, `v0.1.0`

1. Merge PR #1 (`feat/v0`), then this branch (`launch/public-prep`), into `main`.
2. Rebuild `dist/keytate-fix.mjs` from the keytate-fix commit the launch ships. Checked 2026-12-08: today's bundle is from `c3d6e19` (December 3), and keytate-fix `main` is 82 commits ahead, with about 4,000 changed lines in `src/engine`. The December 3 bundle opens PRs in seven categories (`tls`, `pq-kex`, `weak-hash`, `weak-cipher`, `randomness`, `jwt`, `rsa-key-size`) with no measured-confidence gate. Hosted `main` opens them only for `pq-key-exchange` and `weak-cipher` at 95% measured confidence or better (`MIN_PR_CONFIDENCE`), and keytate.com sells self-hosted as Fix's "CLI and GitHub Action". After the rebuild:
   - update the README's "built from the Keytate Fix engine as it was on December 3, 2026" line to the new date;
   - update the `categories` input in `action.yml` and the README to the rebuilt `PR_CATEGORIES`;
   - decide in keytate-fix whether the CLI's `fix` command should keep `minConfidence: 0` (on `main` it applies changes the hosted app holds back as issues).
3. Smoke test on `main`: `node dist/keytate-fix.mjs scan <dir> --cbom /tmp/c.json --sarif /tmp/s.sarif` exits 0 and writes CycloneDX 1.6.
4. Run the Action once from another repo (keytate/fix-testbed) pinned to the `main` commit sha, with `sarif: true` and a `fail-on`. Check the code-scanning alerts, the `keytate-cbom` artifact and the job summary.
5. Tag and push:
   ```sh
   git tag -a v0.1.0 -m "Keytate Fix action v0.1.0"
   git tag -f v0 v0.1.0
   git push origin v0.1.0
   git push origin v0 --force
   ```
6. Draft the GitHub release from `v0.1.0` (see Marketplace below) and publish it.

### Later releases

`git tag -a v0.1.1 -m ...`, then `git tag -f v0 v0.1.1 && git push origin v0.1.1 && git push origin v0 --force`, then a release from `v0.1.1`. Move `v0` only after the release's own smoke test passes.

## Going public

1. Merge to `main` first: the public history should start with the reviewed v0, not a branch.
2. Check the history has nothing private: `git log -p --all | grep -iE "secret|token|password|KFX1\.[A-Za-z0-9_-]{20,}"`. A real license key or private key must never be in the history. Signed test keys in the bundle must be the public verification key only.
3. Settings > General > Danger zone > Change visibility > Public.
4. Repository description and website: `https://keytate.com/fix`. Topics: `cryptography`, `post-quantum`, `cbom`, `cyclonedx`, `sarif`, `github-actions`, `security`.
5. Confirm GitHub detects the license as "Other" (it is a custom license, not an OSI one). That is expected.
6. Then on keytate-fix: un-hide `ACTION_QUICKSTART` (`src/config/site.ts`), which 404s while this repo is private (CLAIMS F27).

## Marketplace listing check

Checked 2026-12-07 against GitHub's "Publishing actions in GitHub Marketplace" page.

| Requirement | State |
| --- | --- |
| Public repository | Not yet: private. Make public first. |
| One `action.yml` at the root | Yes, and no other action metadata in the repo. |
| `name` unique: not an existing Marketplace action, user, org or category | "Keytate Fix": `github.com/marketplace/actions/keytate-fix` and `github.com/keytate-fix` are both 404. Re-check on the day. |
| `description` short enough for the listing (125 characters) | 121 characters. |
| `branding.icon` is a Feather v4.28.0 icon | `lock`. |
| `branding.color` is allowed | `black` (allowed: white, black, yellow, blue, green, orange, red, purple, gray-dark). |
| Every input and output has a description | Yes. |
| Publisher has two-factor authentication | Check on the publishing account. |
| The `keytate` org has accepted the GitHub Marketplace Developer Agreement | Not yet. The "Publish this Action to the GitHub Marketplace" checkbox stays disabled until an org owner accepts it. |
| Categories | Primary: Security. Secondary: Code quality. |

The listing is created from the release form: open `action.yml` on `main`, click **Draft a release**, tick **Publish this Action to the GitHub Marketplace**, choose the categories, select tag `v0.1.0`, publish.

## npm (optional, after the Action)

The package name `keytate-fix` was free on 2026-12-07 (`npm view keytate-fix` returned 404). `npm publish` from a clean `main` at the release tag publishes `dist/keytate-fix.mjs`, `action.yml`, `README.md` and `LICENSE` (check with `npm pack --dry-run`). The README uses the `npx -y github:keytate/fix-action scan` form, which works once the repo is public. After the npm release, switch the README to `npx keytate-fix scan`.
