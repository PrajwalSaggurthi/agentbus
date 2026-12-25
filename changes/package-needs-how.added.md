- **A package says what it needs and how to get it.** An integration package says
  which token to make, with which rights, and where. A package can also name what
  a runner must have, such as `codex`, and how to install it. `GET
  /api/v0/packages` and `GET /api/v0/integrations` show each need, and whether it
  is met now.
- **Saved agents show `ready` and `why`,** as integrations do. `why` is the first
  need that is not met, in the package's own words. A turn on a machine without
  the agent's program ends with those words too, when its package has them.
- **An unmet need never stops an add.** You can add first and set up after.
  AgentBus installs nothing. Until an integration's needs are met, its calls are
  refused and not sent.
- **If you write packages:** an integration package whose service takes a secret
  must now have `needs.secret.how`. One whose service takes none may not.
