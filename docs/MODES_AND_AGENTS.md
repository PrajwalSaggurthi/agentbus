# Modes and agents in detail

The README gives the short version. This page has the details: what the wall allows, what
each agent gets, logins and keys. The code and [SECURITY.md](../SECURITY.md) are the source.

## The three modes

Each agent has a mode. You choose it when you make the agent, and you can change it later. The
New agent dialog starts on Direct. There is no default: `POST /api/v0/agents` without `mode` is
refused with 400. A session works the way its agent does: a Copy agent in a copy, a Direct agent
in your folder.

An agent can start from a package: a ready-made agent with a name, a role and a mode.
`GET /api/v0/packages?kind=agent` lists them, and
`POST /api/v0/agents {"from": {"package": "reviewer"}, "with": {"harness": "codex"}}` makes one.
Fields you send win over the package's. The package grants nothing: only who may make an agent
may make one from a package. A package can list the policy lines its role needs, under
`needs.policy`. The list shows them before you make the agent, and the agent's key gets them. Your
own key must hold each `allow` line. Send `policy` to use your own lines in place of the package's. A newer
package changes no key of an agent you already have.

A package can also say what a runner's machine must have, such as `codex`, and how to install it,
under `needs.runner`. The list shows whether each is there now. You can make the agent before it is:
the agent then shows `ready: false`, with the package's own words in `why`. A name no runner can
report yet, such as `browseros`, always shows as missing. AgentBus installs nothing. A turn on a
machine without the agent's program ends failed, and says how to install it.

An agent's description is its role, up to 16 KiB. A Claude Code or
Codex turn is told the whole role. OpenCode and Antigravity turns get no instructions (see Known
limits below), so they do not get the role either.

- **Direct.** The session works in your folder itself, like your terminal. No wall; of your
  permission rules only Forbid applies.
  A Direct agent reaches what you reach. It may do what its own key may do. Each agent has one, made
  with it, and it takes nothing away unless you say so: a Direct agent can then manage AgentBus as
  you can, its settings, saved agents, keys and approvals included. To let it do less, narrow its
  key: send `policy` with `POST /api/v0/agents`, or change it later with
  `PATCH /api/v0/keys/{id}`. `GET /api/v0/keys` lists each agent's key by `agent`. For example,
  `{"forbid": [{"action": "permissions"}]}` keeps it from all of the above. The change holds from
  its next turn.
- **Copy.** The agent can only change its own copy; your code changes only through
  Apply. Several sessions can work on the same code at
  once. Of your permission rules only Forbid applies in Copy, so nothing waits for you. A Copy agent acts only on its own
  work: it cannot change settings, saved agents, keys or approvals.
- **Sandbox.** Copy, with your permission rules on. Allow, Ask and Forbid in
  Settings in the cockpit decide every command and tool, so a call can wait for you or be refused.
  The rules guard against mistakes. They are not a security boundary: a program that runs other
  code can get past them. The wall and Apply are the boundary.
  A tool rule is `tool:edit` (the agent's own file edit tools), `tool:*` (every tool) or an
  AgentBus tool, such as `tool:ask_agent`. Claude Code's own names, such as `tool:Write`, are
  not rules. A rule no agent can apply is refused when you save it, saying why. One saved
  before is kept and listed as not applying.
  A Forbid applies in every mode: Direct and Copy allow every command and tool but what you
  forbid. OpenCode and Antigravity turns refuse to start with a forbidden command, as they do in
  Sandbox.

Copy keeps the agent's writes to its own copy. It does not hide your secrets: see
[Known limits](../README.md#known-limits).

| | Direct | Copy | Sandbox |
|---|---|---|---|
| Works in | your folder | its own copy | its own copy |
| Wall around the agent | none | srt | srt |
| Writes | anywhere | its copy, its own temp folder, its caches, each agent's own state | as Copy |
| Network | open | open | open, as Copy |
| Docker, ssh-agent | open | open | open, as Copy |
| Home | yours | yours, with your setup | as Copy |
| Secrets | readable | readable | readable, as Copy |
| Permission rules | Forbid only | Forbid only | all of them |
| The agent's writes reach your folder | at once | only through Review and Apply (Docker is a way past it) | as Copy |
| On AgentBus | anything you can do | only its own work | as Copy |

**The wall.** In Copy and Sandbox the whole agent runs inside one wall that AgentBus builds with
srt: its commands, hooks, MCP servers and file tools, the same for every agent. The agent writes
only its copy, its own temp folder (`$TMPDIR`; the shared `/tmp` is not writable), the session's
package and build caches, and each agent's own state. Everything else is refused, and on a Mac each
refused write is in the record. Closing the session removes the temp folder and the caches. The
wall hides AgentBus's data folder (its keys and record). Your setup comes in read only. A
turn on a tool's own login can read that tool's login, as the tool does in your terminal.

**Sandbox** keeps each agent's own permission checks on. In every mode each tool's own subagents
are off where the tool allows it (the table under What each agent gets); an agent asks another
with `ask_agent`. A Codex Sandbox turn whose rules
forbid edits is refused at its start: Codex's only edit check is its own sandbox, which cannot start
inside the wall. A Copy turn turns each agent's own checks off, so an OpenCode or Antigravity Copy
turn whose rules forbid edits is refused at its start too, and so is a Codex one. In the API it is `"mode":"sandbox"` on the agent (`PUT /api/v0/agents/{id}`). Still to come:
hidden secrets, a home of its own, a network allow-list, Docker and ssh-agent closed, and git push
held until Apply.

**What Copy needs.** A runner needs srt for Copy and Sandbox. The release tarball and Homebrew ship
AgentBus's own tools, pinned, in `libexec/agentbus-tools` beside `agentbus`: srt, the Node.js it
runs on, the git a copy keeps its checkpoints with, and on Linux bwrap, socat and ripgrep. You
install none of them. On Linux they need glibc, so on musl (Alpine) Copy is refused. The shipped git
needs glibc 2.34 or later; on an older system (Debian 11, Ubuntu 20.04, RHEL 8) the runner uses the
git on PATH. A source build or `go install` needs srt on PATH, on Node.js 22.12 or later (on Linux
also bwrap, socat and ripgrep), until it fetches the tools itself.

## Review, apply, discard

A Copy or Sandbox session's **workspace** holds its copy, and its file changes are held for you. Open the
session, read what each turn changed, and ask another model to check it with **Review**, right next
to Apply. Then **Apply** writes the changes into your folder, or **Discard** drops the copy. What a
turn's commands did outside the copy is shown in the turn view; it is not undone.

## What each agent gets

| | Claude Code | Codex | OpenCode | Antigravity (agy) | Shell |
|---|---|---|---|---|---|
| Access | its own login (Claude subscription), or an Anthropic API key | its own login (ChatGPT), or an OpenAI API key | OpenRouter or xAI key (its own login: not yet) | its own login (Google), or a Gemini API key | none: it runs no model |
| Copy: AgentBus's wall around the whole turn | yes, checked live | yes, checked live | yes, checked live | yes, checked live on its own login | yes: run_command's in a fork of the asker's copy, a "!" line in the session's own copy |
| Sandbox: the permission rules apply | all | all | all | tool and API rules; shell Forbid and Ask rules are refused, since the gateway cannot read Gemini's format | command rules for run_command; none for a "!" line (the mode's wall still holds) |
| Every model call recorded | yes | yes | yes | yes | no model calls |
| AgentBus builds each turn's history (own replay) | yes | yes | yes | no: the vendor's own resume | not needed |
| A note reaches a running turn | yes | yes | yes | at the next turn's start | no |
| Can ask other agents, review, run_command | yes | yes | yes | yes | no |
| Can be the reviewer (review_turn) | yes | yes | yes | yes | no: it has no model to read a turn |
| Turned off by AgentBus | its own subagents and agent messaging: it asks with `ask_agent` | its own subagents, ChatGPT apps and plugins | its own subagents | nothing: it cannot turn off its own subagents | none |
| Known limits | chained commands can be blocked by its own rules in Sandbox; its Chrome browser does not run, since it needs the tool's own sign-in | a Sandbox turn whose rules forbid edits is refused | gets no instructions, only AgentBus's tools; a turn with forbidden or asked commands is refused; a command on no list is refused, not held; below a git repository's root it runs without edits, since OpenCode would edit the whole repository | gets no instructions, only AgentBus's tools; a turn with forbidden or asked commands is refused; it cannot turn off its own subagents | runs one command line; an agent starts one with run_command, you with a "!" line |

## Logins and keys

A turn on a subscription uses the tool's own login on the machine that runs it: run
`claude auth login` or `codex login` there once, or run `agy` and log in. The tool's calls still
go through AgentBus, so every call is recorded. The Machines page shows each tool's login on each
machine: Logged in, Not logged in, or Unknown. A turn on a machine where the tool is not logged in
ends with a sentence that says how to log in. The rest of your setup comes along, since the turn
runs in your real home: `CLAUDE.md`, hooks, plugins, skills, and logins such as `gh`, `aws`,
`ssh` and `gitconfig`.

An agent made with `home: agent` can have a login of its own on a machine. `GET /api/v0/runners`
lists each agent home on each machine under `logins`: its path, whether it is signed in, and
`line`, the tool's own sign-in line for that home. Run that line on the machine, as you, such as:

```sh
env -u CODEX_ACCESS_TOKEN -u CODEX_API_KEY -u OPENAI_API_KEY CODEX_HOME=/path/to/home/.codex codex -c 'cli_auth_credentials_store="file"' login
env -u SSH_CONNECTION -u SSH_CLIENT -u SSH_TTY -u GEMINI_API_KEY -u GOOGLE_API_KEY ... HOME=/path/to/home DBUS_SESSION_BUS_ADDRESS=disabled: agy
```

It is the tool's own sign-in, unmodified, with its config folder set to the agent's home (for
Antigravity, `HOME`), started as the agent's turns there are: each `env -u` removes a variable
they run without, and each `NAME=value` is one they get, so the sign-in keeps the login where the
turns look: Antigravity stores its login another way when
it sees an SSH session. The tool keeps the login there and renews it itself. AgentBus never reads, copies or renews it. The
agent's turns on that machine then use it, and no key or token set in the runner's environment or
in a settings file. Until then a Claude Code or Codex agent uses your own login there; an Antigravity agent does not run. A turn that starts while you sign
in may fail; run it again. The agent's home never holds anything of your login, so signing it in
never touches yours. A Codex turn on your login runs with a Codex folder of its own for that turn,
removed when it ends: Codex's own files of that turn (its history, logs) are not kept, and the
next turn continues from AgentBus's record. An Antigravity agent with `home: agent` has no way to
your login: its turns run on its home's own login, so sign it in on each machine before its turns
can run. A link to your login that an earlier turn left in its home is removed.

Once its home has been read signed in, an agent never moves to your login on its own. If the tool
later reads that login signed out, the agent's turn ends and names the line to sign it in again.
`home` cannot be changed later: to use your own login again, create another agent and start a new
session with it. A login stays on the machine where it was signed in.

An agent can use an API key instead. Set it once as a secret: an OpenRouter key
(`model/openrouter`) for any OpenRouter model, or the vendor's own key (`model/anthropic` for Claude
Code, `model/openai` for Codex, `model/gemini` for Antigravity). Set it with
`PUT /api/v0/secrets/model/<name>`, the body `{"value": "..."}` and the header `If-None-Match: *`.
To replace it, or to remove it with `DELETE`, send `If-Match: "<version>"`, in quotes, with the
version `GET /api/v0/secrets` lists. AgentBus adds it only
to that vendor's model calls. It never shows it again or gives it to an agent. An agent's **access** says which it
uses:

- `subscription`: the tool's own login on the machine that runs the turn. The model is optional.
- `openrouter`: an OpenRouter key. The model is required, in OpenRouter's naming.
- `api`: the vendor's own API key, the secret `model/<name>`. The model is optional.

OpenCode 2 or later (`curl -fsSL https://opencode.ai/v2/install | bash`) runs on an OpenRouter key
(`openrouter`) or an xAI key; its own sign-in is not used yet.

## Use any model

Claude Code can run on any model OpenRouter offers. The agent is still Claude Code; only the model
behind it changes. Set an OpenRouter key (`model/openrouter`). Then add a Claude Code agent
with access `openrouter` and a model id in OpenRouter's naming, such as `openai/gpt-oss-120b` (GPT)
or `deepseek/deepseek-v4.1-flash` (DeepSeek). Start a session with it as in the Quickstart. To have
another model check the work, add a second such agent with another model id, and ask the first
agent to have it check the work.

Claude Code's tools are tuned for Claude, so other models may behave differently. Give clear steps
and read what they reply.

## More machines

Agents can also run on other machines (early, lightly tested): start `agentbus up -listen 0.0.0.0`,
then see `agentbus join --help` on the other machine.

## The sign-in link

`agentbus up` prints a sign-in link, `http://127.0.0.1:8787/?t=…`, and `-open` also opens it. The
link works once, for 10 minutes. For a new one, run `agentbus open` in another terminal: it opens a
new link for the running `up`, with no restart (`-print` only prints it). It needs no key, so it
is also the way back in if you revoke every key. It asks `up` through a socket in the data
folder that only your OS user can open, so it works on the machine that runs `up` only.

## API keys

Scripts and tools call the API with an API key. The first `agentbus up` shows your first key once,
on the terminal. It is also in the file `token` in the data folder (`$AGENTBUS_HOME`, by default
`~/.local/share/agentbus`) until you remove it. Keep keys where you like: a password manager, the
Keychain, an environment variable. Make one key per tool with `POST /api/v0/keys`, and revoke any
key, the last one too, with `DELETE /api/v0/keys/{id}`. Anyone with a key controls your agents, so
keep keys to yourself. SECURITY.md says how to move the first key out of the data folder.

Your first key is the root key. It holds everything. Every other key is made from a key and starts
with all that one may do. Its policy only takes away:

```json
{"name": "weekly report", "policy": {
  "allow":  [{"action": "read"}, {"action": "startTurn", "on": "Agent::Writer"}],
  "forbid": [{"action": "read", "on": "Session::s_private"}]}}
```

- **`allow` absent** keeps everything the key above holds. **`allow` with lines** keeps only those.
  **`allow: []`** keeps nothing.
- **`forbid`** takes away, and wins over `allow`.
- **`action`** is a level (`read`, `write`, `delete`, `send`, `permissions`) or one action, such as
  `startTurn`. **`on`** names what it is about, such as `Agent::Writer`. `*` in a name matches
  anything but `/`, and `**` matches anything. Agent names can hold a `/`, so write `Agent::**` for
  every agent.

You cannot hand down more than a key holds. A line that names something that does not exist yet is
kept, with a warning, and matches nothing until it does. Change a key's policy with
`PATCH /api/v0/keys/{id}` and the `version` you read. The key's next request follows it, and an
agent follows it from its next turn: a running turn keeps what it started with.

A refused call answers 403 and says which key and which line refused it. The record keeps it too.

**Every agent has a key of its own**, made with it. Its turns act with that key, whoever asked, and
what they make is below it. It has no value. To make an agent that may do less, send `policy` with
`POST /api/v0/agents`; to change it later, `PATCH` the key its `key_id` names. Copy and Sandbox
agents make no keys.

Revoking a key ends it and every key and agent made below it, from their next use.
`GET /api/v0/keys/{id}/made` lists them first. Apart from them it lists the turns that key asked for,
which go on, for you to stop. An agent whose key ended, or that you removed, takes no new turn: the
refusal names the key.

## Following up with an agent

`ask_agent` opens a new session on the agent you ask. To follow up, name that session
(`session`): your message goes to the same agent, in the same copy with its earlier work. If the
agent is idle, the message is its next turn; if it is working, the message steers into the running
turn. An agent may continue a session it opened, or one below it, and no other.

## Session history

AgentBus keeps each conversation's history within a budget of the model's window; the record keeps
every byte.
