# Configuration

Both implementations read the same YAML file, `~/.config/sentinel/sentinel.yaml` by default. `--config <path>` goes before the subcommand:

```bash
sentinel --config ./sentinel.yaml status
```

## Fields

```yaml
server:
  host: "127.0.0.1"                  # default 127.0.0.1
  port: 9800                         # default 9800
  data_dir: "~/.config/sentinel/data"  # keys, state, receipts; ~ is expanded

fsm:
  initial_state: "idle"              # must be one of the states

  states:
    idle:
      description: "No active workflow"   # optional
      allowed_tools: [".*"]               # regexes, matched against the whole tool name
    planning:
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

  transitions:
    - { from: idle, to: planning, trigger: manual }
    - from: "*"                      # any state
      to: idle
      trigger: manual
    - from: planning
      to: testing
      trigger: bash                  # a tool name: fires when that tool is allowed
      guards:                        # every guard must match
        - field: command             # a key in the tool input
          pattern: "^(pnpm|npm)\\s+test"   # regex, searched anywhere in the value
```

- A tool is allowed if any pattern in `allowed_tools` matches the whole name (`read|readme` matches `readme`, `rea` does not match `read`).
- A transition with a tool name as `trigger` runs after `/gate` allows that tool and all its guards match. The receipt for that call carries the state before the transition.
- Quote any text YAML would read as a number or boolean (`trigger: "5"`, `description: "yes"`): the Python side refuses an unquoted one, the Rust side reads it as its text ([details](python-and-rust.md#where-they-differ)).
- `manual` transitions are listed by `/state` and `sentinel state`, but `/transition` (and `sentinel transition`) accepts any state defined under `states`, whether or not a transition to it is listed. Unknown states are rejected with 400.
- The Python server uses Python's `re`, the Rust server the `regex` crate. Lookaround and backreferences work only in Python; the Rust server refuses to load a config that uses them.

## Example configs

- The Python `sentinel init` writes five states: `idle`, `planning`, `developing`, `testing`, `reviewing`, with `npm test`/`pnpm test` moving `developing` to `testing`.
- The Rust `sentinel init` and `sentinel.yaml.example` have ten: the five above plus `thinking`, `reading`, `writing`, `committing`, `pushing`, each reachable from any state. The pi extension's automatic transitions use these names ([pi extension](pi-extension.md#state-guesses)).

`sentinel init` never overwrites an existing config or key.

## Another location

`sentinel init --data-dir <dir>` puts the keys in `<dir>`, but the config it writes still says `~/.config/sentinel/data`. Set `data_dir` to the same place before starting:

```bash
sentinel --config ./sentinel.yaml init --data-dir ./data
# edit sentinel.yaml: data_dir: "/absolute/path/to/data"
sentinel --config ./sentinel.yaml status
```

A relative `data_dir` is resolved against the directory the server is started from, not against the config file.
