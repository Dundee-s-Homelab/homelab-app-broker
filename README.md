# app-broker

The gate between Claude (and other agents) and Ben's TrueNAS homelab. Agents propose apps,
ask for time-boxed grants, deploy through checks, and get secrets from Proton Pass, and Ben
approves each step in Telegram. It's an MCP server on port 8765 (behind MetaMCP).

## How changes reach the server

- `main` only changes through a pull request that Ben merges. A branch ruleset requires
  pull requests and blocks force pushes. Agents open PRs and never merge them.
- Komodo deploys the stack `app-broker` from `main` (`compose.yaml`). It's the same container
  the old TrueNAS custom app ran, with the code coming from this repo.
- Secrets never go in git. `broker.env` (settings and tokens), `secrets/` (GitHub App key)
  and `data/` (database, pass-cli session) live in `/mnt/ssd_pool/apps_data/app-broker`.
  `broker.py` reads `broker.env` at start (`BROKER_ENV_FILE`).
- CI runs the tests on every PR.
- If a deploy breaks the broker, revert the PR on GitHub and Komodo deploys the previous
  version.

## Tools

`propose_app`, `request_grant`, `get_request`, `deploy`, `release_grant`, `set_exposure`,
`delete_app`, `list_apps`, and `sync_secrets` for linked stacks.

**Linked stacks.** These are apps Komodo deploys on its own, such as docrag. They are listed
in `LINKED_STACKS` in `broker.env`, as `stack=repo:path/to/refs.env`. `sync_secrets(stack)`
reads that references file from the repo's `main`, asks Ben in Telegram about each new or
changed reference, writes the values into the stack's environment as Komodo secret
variables, and redeploys the stack. A reference Ben already approved is refreshed without
asking.

## Tests

```
pip install -r requirements.txt pytest
python -m pytest -q
```
