# Scenario Schema

A scenario is a YAML (or JSON) file with the same shape as the built-ins in
`src/scenario/*.yaml`. Load any file with `run --scenario path.yaml`; check one
without sending with `run --scenario path.yaml --validate`.

`--validate` reports two error classes:

1. **Parse errors** (from serde) — unknown `do:` variant, missing required
   field, wrong type. Reported with `line`/`column`; validation stops here.
2. **Semantic issues** (from `scenario::validate`) — cross-field problems serde
   can't see (see [Validation rules](#validation-rules)). All are listed at once.

Exit code is `0` when clean, `1` when any issue is found.

## Top level: `Scenario`

| field | type | required | default | notes |
|-------|------|----------|---------|-------|
| `name` | string | yes | — | must be non-empty |
| `description` | string | no | `""` | |
| `modality` | string | no | none | UI hint (`events`/`metrics`/`flow`); the format-pack has the final say |
| `stages` | list of `Stage` | yes | — | must be non-empty |

## `Stage`

| field | type | required | default | notes |
|-------|------|----------|---------|-------|
| `id` | u32 | yes | — | should be unique across the scenario |
| `name` | string | yes | — | |
| `mitre` | list of string | no | `[]` | each must be an ATT&CK technique id (see rules) |
| `note` | string | no | `""` | |
| `gap_after` | float | no | `0` | real seconds to wait after the stage (before `--speed`) |
| `steps` | list of `Step` | yes | — | must be non-empty |

## `Step`

A step carries timing plus one operation (the `Op` fields are inlined via
`#[serde(flatten)]`, so `do:` and the op's own fields sit directly on the step).

| field | type | required | default | notes |
|-------|------|----------|---------|-------|
| `pause` | float | no | `0` | real seconds after each emitted event (before `--speed`) |
| `repeat` | u32 | no | `1` | repeat count for **atomic** ops (ignored for macros) |
| `do` | string | yes | — | the op variant tag (snake_case); selects the fields below |

## Operations (`do:` values)

Atomic ops render 1:1 into a target platform's bytes. Macro ops are expanded by
the engine into many atomic ops and ignore `repeat`.

### Firewall / network
- `firewall_deny` — `src`, `dst`, `dport`; optional `sport`, `proto` (default `tcp`)
- `firewall_built` — `inside_ip`, `inside_port`, `outside_ip`, `outside_port`, `conn`
- `firewall_teardown` — as `firewall_built` plus `bytes`; optional `duration` (default `0:00:02`)
- `net_traffic` — `src`, `dst`, `dport`, `user`, `app`, `sent`, `recv`

### Windows Security
- `win_logon_success` — `host`, `user`, `src_ip`, `logon_type`, `ws`; optional `sid`
- `win_logon_fail` — `host`, `user`, `src_ip`, `ws`
- `win_proc_create` — `host`, `user`, `proc`, `parent`, `cmdline` (`%%PSENC%%<cmd>` expands to an `-enc` PowerShell line)
- `win_special_logon` — `host`, `user`
- `win_service_install` — `host`, `svc`, `path`
- `win_file_access` — `host`, `user`, `path`, `proc`
- `win_log_clear` — `host`, `user`
- `win_audit_policy_change` — `host`, `user`

### Linux
- `ssh_fail` — `host`, `user`, `src_ip`, `port`
- `ssh_accept_pubkey` — `host`, `user`, `src_ip`, `port`; optional `keyhash`
- `ssh_accept_password` — `host`, `user`, `src_ip`, `port`
- `linux_log` — `host`, `pri`, `prog`, `msg`

### Web server (`weblog` pack)
- `http_access` — all optional: `src`, `user`, `method` (`GET`), `uri` (`/`), `proto` (`HTTP/1.1`), `status` (`200`), `bytes` (`0`), `referer` (`-`), `agent` (`Mozilla/5.0`)
- `http_error` — all optional: `client`, `module` (`core`), `level` (`error`), `msg`

### DNS (clean-room)
- `dns_query` — `qname`; optional `qtype` (`A`), `resolver`

### Macros (expanded by the engine)
- `port_sweep` — `src`, `dst`; optional `ports` (empty ⇒ the built-in perimeter set, 118 ports), `sweeps` (`4`), `step_pause` (`0.35`), `sweep_gap` (`5.0`)
- `password_spray` — `dst`, `src_ip`, `ws`, `users`; optional `rounds` (`4`), `step_pause` (`0.8`), `round_gap` (`5.0`)
- `ssh_brute` — `host`, `user`, `src_ip`, `base_port`; optional `count` (`8`), `step_pause` (`2.5`)
- `noise` — optional `count` (`30`), `step_pause` (`0.5`)
- `web_noise` — optional `count` (`30`), `step_pause` (`0.5`)
- `dga_beacon` — `seed`, `tld`; optional `count` (`12`), `step_pause` (`0.4`)
- `dns_tunnel` — `domain`; optional `messages` (`10`), `step_pause` (`0.4`)

## Validation rules

`--validate` flags:

- empty scenario `name`, or no `stages`
- a stage with no `steps`
- duplicate stage `id`
- a `mitre` tag that is not an ATT&CK technique id — `T` followed by ≥4 digits,
  optionally `.` and a digit sub-technique (`T1059`, `T1059.001`). Tactic ids
  like `TA0001` are rejected.
- macro arguments that would expand to nothing or panic: zero `sweeps` /
  `rounds` / `count` / `messages`, an empty `password_spray.users`, or an empty
  `dga_beacon.tld` / `dns_tunnel.domain`.
- an unknown `--pack` (only checked when `--pack` is passed)

Field defaults above are filled in silently and are never flagged.
