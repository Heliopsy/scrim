## ADDED Requirements

### Requirement: Entry links reach the human outside the agent's terminal

The daemon SHALL deliver a `secret_ask_human` entry link to its log, to the desktop notifier with an
action that opens the link, and to the ntfy notifier with the link as click target, where those are
configured; webhook and plugin notifiers SHALL NOT get it. After the agent exits, `scrim run` SHALL
list its session's links still open. The link SHALL NOT be written into the agent's terminal while
the agent runs, nor be given to the agent.

#### Scenario: Desktop notification opens the entry page

- **WHEN** an agent of a `scrim run` session calls `secret_ask_human` and the daemon has a desktop
  notifier
- **THEN** a desktop notification shows the prompt and the link, and clicking it or its Open button
  opens the link in the browser

#### Scenario: Link still open when the agent exits

- **WHEN** the agent exits before the human used the link and the link has not expired
- **THEN** `scrim run` prints the reference, the prompt and the link after the agent exited, and
  printed nothing into the agent's terminal while it ran

#### Scenario: Only the session's scrim run lists its links

- **WHEN** a process other than the session's `scrim run` asks the daemon for the session's open
  links, including the agent with the session token
- **THEN** the daemon refuses
