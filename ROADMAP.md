# Roadmap

The basic direction. Not a dated plan. Each issue sits in a milestone, so you can see what comes first.

## Done: one developer, many agents (up to 0.7.3)

- **Any agent, any model.** Claude Code, Codex, Antigravity and OpenCode, and any model through OpenRouter.
- **Agents work together.** One agent asks another, from any vendor, to answer, build or check its work.
- **Each agent has a mode.** Direct works in your folder; Copy works in its own copy, and your code changes only when
  you Apply; Sandbox is Copy with your permission rules on.
- **Talk to a busy agent.** A message reaches it while it works.
- **See everything.** Every model call, a live map of who asked whom, and what each agent, key, session and turn cost.
- **Each agent has its own key,** and you say what each key may do.
- **GitHub without handing out your token.** AgentBus adds it to each call; no agent holds it.
- **Ready-made agents and integrations,** each saying what it needs.

## Now: simpler, one release at a time

- **0.7.4, one permission system:** the rules on keys replace modes, approvals and the Settings rules, and cover
  integrations too.
- **0.7.5, simpler sessions:** start one without a folder, delete one completely, and a clearer API for assistants.
- **0.7.6, work runs anywhere:** agents in containers, each turn sent to a machine that has what it needs, and sessions
  that move to another machine.
- **0.7.7, folders by rule:** choose which folders each agent may read, write or not see at all.
- **0.7.8, schedules and programs:** agents that start on a timer, and ready-made workflows you can install.
- **0.7.9, agents work in your folders directly:** Copy and Apply are retired.

## Then

- **0.8, connections:** other services your agents work with, their credentials kept by AgentBus, never by an agent.
- **0.9, hosted control:** one shared place to run and watch agents, while the work runs on your own machines.
- **1.0, teams:** more than one person, each with their own agents, sharing the ones they choose.

## Where help is welcome

Issues labelled **wanted now** matter most this month; **good first issue** are small with a starting point in the
code; **design first** means: post a short plan in the issue before writing code.

- **Usage reports:** use AgentBus on your own work and tell us what got in the way (see CONTRIBUTING.md).
- **More model routes:** local OpenAI-compatible endpoints (Ollama, LM Studio), the OpenAI Chat Completions format.
- **More harnesses:** the Gemini CLI, Muse Code.
- **Roles:** start an agent from a role file, such as the ones in agency-agents.
- **The first-run path:** clearer messages, the install script, the README.
- **Prices that stay current:** where the built-in price table drifts from a public source.
- **Testing:** the first ten minutes (UI and UX rough edges), and security holes.

Ideas and requests: open an issue.
