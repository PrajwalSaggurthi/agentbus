- **Integrations**: add another service's MCP tools at the tools edge
  (`POST /api/v0/integrations`), from a package or by hand, with a person's
  own API key only: never a turn's token, nor a key a turn made. Control
  adds its secret (`integration/<name>`) to each call; no turn holds it,
  and removing the integration removes the secret. Set the secret before
  you add one. Setting it again later is taken at once; a call that had not
  left yet then fails, and is made again.
- **GitHub through the edge**: the `github` package offers GitHub's reading
  tools and pull requests from `agent/*` branches of one repository onto
  `main` (no merge, no edits to pull requests), and git's own clone, fetch
  and push.
- **What a push may do is GitHub's to say.** Its rulesets and the token's own
  rights are what limit a push. AgentBus limits no branch and refuses no tag,
  delete or forced push. Set the rulesets and choose the token's rights
  before you add the integration, and check that the token cannot bypass
  them.
- **git is passed through.** A turn's git reaches the service through
  control, which adds the token and passes git's bytes on as they come,
  without reading them. A refused push shows the service's own reason. No
  header of the service reaches the turn, and its error pages are replaced
  by fixed words. No size or time limit, and a small fixed buffer of memory
  for each request. A turn or a key has at most 16 git requests under way at
  once, and all of them 128.
- Your rules decide git by two names, `<name>_git_read` and
  `<name>_git_push`: allow, ask or forbid. An ask shows the repository. A
  push over 1 MiB asks twice, because git sends it as two requests.
- Each git request is recorded with its turn, repository, status and the
  bytes each way. A status of 200 on a push does not say the service took
  it: only git's own answer says that.
- Integrations stay a generic pass-through, never an adapter per service. An
  HTTP form never passes git's smart HTTP: that is the git form.
