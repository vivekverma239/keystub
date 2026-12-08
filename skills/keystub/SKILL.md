---
name: keystub
description: Moves real API keys out of .env files, code, sandboxes and coding agents with Keystub (keystub.app), a proxy that swaps a stand-in token (sk-stub-…) for the real key on the way out. Use when a project keeps API keys or secrets in .env (OPENAI_API_KEY, ANTHROPIC_API_KEY, GITHUB_TOKEN, STRIPE_API_KEY…), when a sandbox, CI job or agent needs credentials it shouldn't hold, when keys need rotating or tokens revoking, or when the user mentions Keystub, keystub, proxy tokens or sk-stub tokens.
---

# Keystub

Keystub keeps real API keys out of processes. A program gets a proxy token
(`sk-stub-…`) where its key used to be, and Keystub puts the real key in
on the way out, only for that service's hosts.

- A **saved key** is a service's real key, saved once under a name (`team`).
- An **environment** (`project/env`, e.g. `my-app/dev`) links one saved key per service.
- A **token** belongs to one environment: an environment token covers every
  service it links; a service token covers the services named with
  `--service` (one, or several: repeat it or give a comma list).
- A linked service reaches a program one of four ways (`kind` in
  `keystub status --json`): a **stand-in** (a token where the key was; the real
  key never leaves Keystub), **minted** (a short-lived credential, such as
  Google Cloud or AWS), a **database** (Postgres, MySQL, MongoDB or Redis:
  `keystub run` points its variable at a local port that reaches it through
  Keystub's gateway, which signs in and logs every statement; the password
  never reaches the box) or a **secret** (the value as it is, such as a
  deploy key).

Do every step with the `keystub` CLI. Don't call Keystub's HTTP API
yourself, and don't edit `.env` files by hand to move keys or tokens: the
commands below read and write them.

If `keystub` isn't on the PATH (`keystub version` fails), ask the user
whether to install it, and on their yes run the installer, which checks
the download against the release's checksums:

```bash
curl -fsSL https://raw.githubusercontent.com/vivekverma239/keystub/main/install.sh | sh
```

It installs to `~/.local/bin`; if that isn't on the PATH yet, call
`~/.local/bin/keystub` until the user opens a new terminal.
Where Node is set up, `npm install -g keystub` installs the same binary
from npm instead.

## Start here

Run `keystub status --json` first, every time, and again after a change.
One call answers: who is signed in (`signedIn`), this folder's environment
(`env`, `envExists`), its `services` with their `kind` and saved key, its
live `tokens` and what each `covers` (null: every service), which variables
in the env file still hold a real key (`file.realKeys`, names only; null
when it can't tell, such as signed out or no env file; a linked secret or
short-lived credential isn't listed, it belongs there), the
installed skill copies (`skill`), and `next`: the command to run next. It
changes nothing and never prints a value. When it can't sign in,
`signedIn` is false and `signInError` says why. `--env-file FILE` and
`PROJECT/ENV` pick others.

## Rules

Follow these every time.

1. **Never see a real key's value.** Don't `cat` or open a `.env` file, don't
   `echo $OPENAI_API_KEY`, and don't run `env` or `printenv`. Keys reach
   Keystub with `--from-env VAR --env-file .env` (read from the file by
   the CLI), `--from-env VAR` (from the environment), or on stdin; never
   as an argument.
2. **Add `--json`** to every `keystub` command except `run` and `env`. The
   result is one JSON value on stdout; a failure is
   `{"error": {"message": …, "exitCode": n}}`.
3. **Never see a token either.** Make tokens with `--write-env FILE`, which
   writes the token into the file and doesn't print it. A token printed
   any other way is shown once: don't repeat it in chat, commits or files.
   Writing a `.env` file replaces the real keys in it, so **ask the user
   first**, every time; then pass `--yes`. The CLI copies the old file to
   `~/.keystub/backups` before it writes, and says where.
4. **Ask the user first** before deleting or revoking anything, and before
   unlinking a service. Deletes and revokes then need `--yes`: nothing
   prompts when stdin isn't a terminal, so without it they fail with exit
   code 2. `envs unlink` takes effect at once, with no `--yes`.
5. Never ask the user to paste a key or an API key into the chat.
6. **Send a token only where the service reads its key**: `Authorization`,
   the service's own auth header, or, for a service that takes its key in the
   URL (Google Maps, Telegram, Mapbox and others), that query parameter or
   path. Keystub refuses a token in any other header or part of the URL.
   It doesn't look in request bodies: never put a token in one, or in a log.

Exit codes: 0 ok, 1 error, 2 usage (a bad command, or a delete without
`--yes`), 3 not signed in, 4 not found, 5 conflict (a name that is taken,
a key that is still linked).

## Decide

Choose the narrowest thing that does the job, and tell the user what you
chose and why.

- **Which token.** Give each place its own token, named for it (`ci`,
  `sandbox-3`, `local-dev`): one revoke then stops one place.
  - A laptop or worktree: `keystub setup` makes and keeps one for the folder.
  - A CI job or a sandbox that calls a few services: a token for just those,
    with an expiry: `--service openai --service anthropic --ttl 1d`.
  - A job that also needs minted credentials (Google Cloud, AWS) or secrets
    (a deploy key): those come only with a token for every service and a
    delivery key (`--delivery`), so use that, with an expiry.
  - A job that uses a database: run it with `keystub run -- CMD` and an
    environment token; the database variable is set for the command, with no
    password in it.
  - Never a token without `--ttl` for a box you don't control.
- **Which key.** Reuse a saved key before adding one: `keystub keys list --json`.
  A teammate's shared key is fine for dev; ask before linking a key named
  for a person or for prod into another environment.
- **Which environment.** One per place the code runs (`my-app/dev`,
  `my-app/ci`, `my-app/prod`). Don't point dev at prod's keys to save a step.
- **Limits.** For an agent, CI or anything that loops, suggest a token limit
  (`--daily`, `--per-minute`) and let the user pick the number.
- **A service the catalog doesn't have.** Check `keystub services list --json`
  first; add your own only with the hosts and variables from the service's
  docs (`services add NAME --hosts … --env-vars …`), and tell the user.
- **When unsure, ask.** Anything that deletes, revokes, unlinks, rewrites a
  `.env` file, or widens a token is the user's call.

## Sign in

Check first: `keystub whoami --json`. Exit code 3 means not signed in:

- **Hosted, a person at the keyboard:** run `keystub login --json` in the
  background (add `--server URL` when the user names a server): it opens
  the approval page in the browser and waits until the code is approved
  or expires. It prints the URL and the code on stderr; tell the user
  both, in case the browser didn't open. When it exits 0, check again with
  `keystub whoami --json`.
- **CI, sandboxes and agents with no browser:** the user sets
  `KEYSTUB_API_KEY` (an API key from the dashboard) and `KEYSTUB_SERVER`
  (its server, e.g. `https://app.keystub.app`) in the environment. The CLI
  won't send the key to a server that isn't named.
- **Self-hosted:** `keystub serve` on this machine needs no sign-in. For
  a server elsewhere, pass `--server URL` and set `KEYSTUB_API_KEY`.

`keystub logout --json` signs out.

## Set a project up

**The short way**, for a folder with a `.env` file. `init` reads `.env`
in this folder and uses the environment `<folder>/dev`; name others with
`--env-file FILE` and `PROJECT/ENV` (e.g. `keystub init my-app/dev --env-file .env.local`).

1. Show the plan, which changes nothing:
   `keystub init --dry-run --json`. Tell the user, in a few lines, which
   services and variables it moves, the environment, and which saved key
   each service gets (`key`). Where the account already has a key for a
   service, a teammate's say, init links it rather than saving the one in
   the file (`shared: true`); say so, since the file's key is then not used.
   `--key-name NAME` saves or uses that name instead. Say what it leaves alone.
   It never saves a long-lived AWS key from the file: Keystub mints
   short-lived AWS credentials from a key saved in the dashboard, so init
   links that key or says to add one there; tell the user. Where the account
   has a short-lived Fly.io or Cloudflare key saved, init links it instead of
   a stand-in.
   A database connection string (`postgres://`, `mysql://`, `mongodb://`,
   `mongodb+srv://`, `redis://`) is a step with `database: true`, under
   whatever variable the code reads (ending in `_URL`, `_URI` or `_DSN`):
   it is kept in Keystub for this environment alone. Suggest a read-only
   database user for an agent, and say that every statement will be logged.
2. On their yes: `keystub init --yes --json`. It adds the services, saves
   each key straight from the file, makes the environment and links the
   keys. The `.env` file isn't changed. Each database is tested at once
   from Keystub's gateway: `checks` has one per database, `ok` or the
   `stage` that failed (`connect`: a firewall or IP allow-list, `auth`,
   `tls`, `database`, `resolve`) with a `hint` to fix it. Tell the user
   what failed and the hint; after they fix it, `keystub doctor --json`
   tests again. Run the app with `keystub run -- CMD`: it sets each
   database's variable to a local port with no password, so the real
   connection string can come out of `.env` (ask first).
3. Ask whether to write the stand-ins into `.env` in place of the real
   keys. First `keystub setup --dry-run --json`: `set` lists the variables
   it would write, each with its `protection` (`never-on-box`: a base URL
   and stand-in, the real key stays in Keystub; `short-lived`: a minted
   credential; `on-box`: a secret as it is); tell the user which. Only on a
   yes: `keystub setup --yes --json`. It makes a token for this folder
   (kept in `~/.keystub/access`, never printed) and answers with the copy of
   the old file (`backup`); tell the user where it is. Running it again
   reuses the token and refreshes short-lived credentials.
4. Check it: `keystub doctor --json`. Each check is `ok`, `warn` or
   `fail`, with what to do in `detail`; exit code 1 means one failed.
5. Deploys: `init` says when the code deploys to Fly.io,
   Cloudflare or Convex (`fly.toml`, a wrangler config, `convex/`). Only when
   the user wants sessions to deploy, have them run `keystub connect` in
   their terminal (it asks per target; Cloudflare needs a token pasted). Fly
   and Convex come from their CLI logins; `--only fly,convex` with `--yes`
   connects those two without a terminal. Never pass `--yes` unasked: it
   makes deploy tokens.
6. Check what was delivered works for what the code does:
   `keystub verify --json`. It makes one read-only call with each
   credential, checks the Google Cloud permissions the code's deploys need,
   and lists the CLIs they need. Show the user `fixes` (a grant command, a
   CLI to install) and run one only on their yes. Then test the app end to
   end in a sandbox (next section).

The steps below do the same one at a time, for anything `init` leaves
alone (a key inside a template, a service the catalog doesn't have).

1. **Find the keys.** Look for `.env`, `.env.local`, `.env.development`,
   `.dev.vars` and similar, then scan each:

   ```bash
   keystub keys scan .env --json
   ```

   It lists each variable's name, never its value: `service` is the
   service that reads it (null for anything else, such as `PORT` or a
   database URL), `added` whether the account has that service, and
   `proxyToken` whether it already holds a token.

2. **Agree on the plan with the user** before changing anything: which
   variables move, the environment (`my-app/dev`), and the key name
   (`team`, `personal`).

3. **Add each service** with `added: false`. Exit code 5 means it is
   added already.

   ```bash
   keystub services add openai --json
   keystub services add acme --hosts api.acme.com --env-vars ACME_API_KEY --json
   ```

4. **Save each real key** from the file:

   ```bash
   keystub keys add openai --name team --from-env OPENAI_API_KEY --env-file .env --json
   ```

   Exit code 5 means a key of that name exists for the service: ask
   whether to replace its value
   (`keystub keys replace team --service openai --from-env OPENAI_API_KEY --env-file .env --json`)
   or to use another name. Exit code 2 about the value's quotes, a `#` or
   a `$` means dotenv loaders would read that line differently, so it isn't
   saved: tell the user what the message says and ask them to fix the line
   (single quotes usually do it); don't open the file yourself.

5. **Make the environment** (its project is made too). Exit code 5 means
   it exists already, which is fine.

   ```bash
   keystub envs add my-app/dev --json
   ```

6. **Link each saved key** into it. `--no-token` skips the service token a
   link makes otherwise; step 7 makes one token for all of them.

   ```bash
   keystub envs link my-app/dev openai team --no-token --json
   keystub envs links my-app/dev --json
   ```

7. **Make a token and write it where the real keys were**, if the user
   agrees (rule 3). `--write-env` sets every key variable of the services
   the token covers (the real keys' lines become the token; missing ones
   are added), copies the old file to `~/.keystub/backups` first, and
   prints the token's ID, never the token. `--base-urls` also points each
   SDK that takes a base URL at Keystub's edge (next section).

   ```bash
   keystub tokens create my-app/dev --name local-dev --write-env .env --base-urls --yes --json
   ```

   Add `--ttl 2h` for a token that expires, and `--service` for some
   services only (`--service openai --service anthropic`, or
   `--service openai,anthropic`); `--write-env` then sets only those
   services' variables. Give each sandbox, CI job or worktree its own token
   (see Decide).

8. **Send requests through Keystub** (next section), run the app or its
   tests, and check with `keystub doctor my-app/dev --json` and that the
   requests arrived:
   `keystub usage my-app/dev --range 24h --json`. Then
   `keystub keys scan .env --json` should show `proxyToken: true` for each
   moved variable.

9. Make sure the `.env` file is in `.gitignore`. A proxy token is still a
   credential.

## Test end to end in a sandbox

Prove the app works with Keystub alone, the way an agent's box runs it:
no `.env` with real keys, only stand-ins and short-lived credentials. Needs
Docker. Tell the user what you're doing first; each step's output names
the next.

1. **Start one**: `keystub sandbox start --port 3000 --json`, with the port
   the app listens on (repeat `--port` for more). It copies this folder in
   without `.git`, dependency folders or any `.env` file but an example,
   makes a 2-hour token for the environment (never printed), runs
   `keystub setup` inside, and installs the CLIs the deploys need. `ports`
   maps each port to an address on this machine.
2. **Fill the gaps it reports** in `notInSandbox`: what the local `.env`
   sets that Keystub doesn't give. Ask the user, never copy on your own:
   - `secrets`: they add them to the environment in Keystub (the dashboard,
     or `keystub init`), then you start again;
   - `config` (URLs, flags, ports): copied in with
     `keystub sandbox stop NAME --json` and
     `keystub sandbox start --port 3000 --copy-env NAME,NAME --json`. The CLI
     copies the values; you don't see them.
3. **Install and run it**: `keystub sandbox exec NAME -- npm ci` (the
   project's own install), then start the app in the background listening
   on 0.0.0.0 (`PORT`, `HOST`), with its log in a file:
   `keystub sandbox exec NAME -- sh -c 'HOST=0.0.0.0 PORT=3000 nohup npm run dev > /tmp/app.log 2>&1 &'`.
   `exec` runs every command through Keystub's proxy (`keystub run`), so
   services with no base URL work too; `--direct` skips it.
4. **Test it the way it's used**: find what the app offers (its README,
   routes, an OpenAPI file, its pages) and call it from this machine at the
   `ports` address: its health check, then the real flows, through its API
   (curl) or its UI (a browser). Run the project's own tests in the sandbox
   too (`keystub sandbox exec NAME -- npm test`). When a flow fails, read
   `/tmp/app.log` in the sandbox; a missing variable means step 2.
5. **Check deploys**, when the user wants that: inside, run
   `keystub sandbox exec NAME -- keystub verify --json`, and only on their
   yes `keystub sandbox exec NAME -- keystub verify --deploy --json`, which
   deploys a throwaway Cloud Run service and Worker and deletes them; never
   the app itself unless they ask.
6. **Confirm it went through Keystub**:
   `keystub usage --range 24h --json` shows the calls.
7. **Stop it**: `keystub sandbox stop NAME --json` revokes the token and
   removes the container. Report what worked, what failed and the fixes.

## Send requests through Keystub

A proxy token works only on its way through Keystub. Pick one:

- **Base URLs, for SDKs that take one** (OpenAI, Anthropic, Gemini, Groq,
  OpenRouter and others): `keystub setup` writes them, such as
  `OPENAI_BASE_URL`. This works with the hosted service and with no proxy
  or CA on the machine. `keystub setup my-app/dev --print --json` shows the
  same lines, with `<token>` where the token goes.
- **A sandbox or CI job**: give it an access, made with
  `keystub tokens create my-app/dev --name ci --ttl 1d --delivery` (three
  variables: `KEYSTUB_TOKEN`, `KEYSTUB_DELIVERY_KEY`, `KEYSTUB_EDGE`; put
  them in the sandbox's environment without printing them). There,
  `keystub setup --json` writes `.env`, exports the same variables from
  `~/.keystub/env.sh` for shells and CLIs, points gcloud at its token, and
  writes the AWS credentials file the aws CLI and SDKs read. For a job that
  needs only stand-ins, leave out `--delivery` and name the services with
  `--service`.
- **The proxy, for every client** (curl, git, any SDK):
  - On a machine running `keystub serve`, or linked to a server with
    `keystub link`, `keystub run -- npm run dev` gives the command this
    worktree's own token; `keystub run --env my-app/dev -- npm test` picks
    the environment.
  - Elsewhere, with a token in `$KEYSTUB_TOKEN`:
    `keystub run --remote https://keystub.example.com -- npm test`
    (a self-hosted server's edge). `--token` also works but shows in `ps`.
  - Hosted: `keystub setup my-app/dev --print --json` also returns
    `remoteProxyLines` (an `HTTPS_PROXY` and CA settings) when the account
    has a remote proxy; `keystub ca -o keystub-ca.pem --json` saves the CA.
- `eval "$(keystub env)"` sets the same variables in a shell or `.envrc`.

## Day to day

- **Rotate a key** everywhere it is linked; tokens keep working:
  `keystub keys replace team --service openai --from-env NEW_OPENAI_KEY --env-file .env.new --json`.
- **Switch an environment to another key:**
  `keystub envs link my-app/dev openai personal --no-token --json`.
- **Stop a service in one environment** (ask first):
  `keystub envs unlink my-app/dev openai --json`.
- **List and revoke tokens** (ask first):
  `keystub tokens list my-app/dev --json`, then
  `keystub tokens revoke tk_123 --yes --json`.
- **Limits** (a level not named keeps its value; `--clear` removes both):
  `keystub projects limits my-app --daily 10000 --json`,
  `keystub envs limits my-app/prod --per-minute 60 --json`,
  `keystub keys limits team --service openai --daily 1000 --per-minute 60 --json`;
  tokens take them when made:
  `keystub tokens create my-app/ci --name ci --daily 500 --write-env .env.ci --yes --json`.
  On hosted, project and environment limits need `keystub login`: with
  `KEYSTUB_API_KEY` they get 403 (exit 1), so ask the user to sign in or set
  them on the dashboard.
- **Usage:** `keystub usage my-app/dev --by service,key --range 7d --json`
  (`--by` also takes `token`, `model`, `operation`, `env` and `project`;
  `--range` takes `24h`, `7d` or `30d`).
- **See what exists:** `keystub keys list --json`, `keystub projects list --json`,
  `keystub envs list --json`,
  `keystub keys show team --service openai --json`.
- **Delete** (ask first): `keystub keys delete team --service openai --yes --json`
  fails with exit code 5 while the key is linked; unlink it first.
  `keystub envs delete my-app/dev --yes --json` revokes its tokens.

- **Keep this skill current:** when `keystub status --json` lists a `skill`
  copy with `current: false` (it doesn't match this CLI's: older, or newer
  from elsewhere), or `keystub doctor` warns about it, tell the user and, on
  their yes, run `keystub skill install`; it takes effect in a new agent
  session.

The full command guide is [references/cli-guide.md](references/cli-guide.md),
the same text `keystub help agents` prints.
