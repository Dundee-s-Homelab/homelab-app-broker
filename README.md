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
`delete_app`, `list_apps`, `sync_secrets` for linked stacks, and the read-only
`list_containers` and `container_logs`.

**Container logs.** `container_logs` reads any container on the NAS through Komodo's API, so
agents don't need Ben to run `docker logs`. It needs no grant and can't change anything. The
broker has no Docker socket. Before lines are returned, the broker removes its own tokens,
Komodo secret variables, secret-looking values from the container's environment, and common
token shapes, passwords in JSON or command arguments, and the server settings MetaMCP prints
when you connect a server from its web page; if it can't look values up, it returns no logs. A secret that is in none of those
places and has no known shape can still get through. Times are in `LOG_TIMEZONE`
(`broker.env`, default `America/Toronto`). Turn the tools on per MetaMCP namespace: an agent
that has them can read every container's logs, not only its own app's.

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
