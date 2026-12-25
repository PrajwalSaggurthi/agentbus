- **The service log goes on after a rotation that fails.** Before, when
  `logs/service.log` was full and its new file could not be opened, nothing
  more was logged until a restart.
