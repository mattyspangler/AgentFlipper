# storage tools

> Every tool validates an absolute path; `storage_write` drives the CLI stdin
> listener, which the generic command path cannot do.

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `storage_list` | read | bounded | `path` (default `/ext`) |
| `storage_read` | read | bounded | `path` |
| `storage_stat` | read | bounded | `path` |
| `storage_md5` | read | bounded | `path` |
| `storage_mkdir` | mutate | bounded | `path` |
| `storage_remove` | destroy | bounded (gated) | `path`, `allow_transmit`, `confirm` |
| `storage_rename` | mutate | bounded | `source`, `destination` |
| `storage_copy` | mutate | bounded | `source`, `destination` |
| `storage_write` | mutate | interactive | `path`, `content` |

**`storage_write`:** sends `storage write <path>`, waits for the listener
banner, writes the content verbatim, sends Ctrl-C, and waits for the prompt.
The firmware opens with `FSOM_OPEN_APPEND`, so writes **append**; a 512-byte or
empty payload gets a `\r` filler before ETX (the firmware's ETX-at-boundary
bug). A parsed pre/post `storage stat` proves the append (`command_ok: true`). Newlines/tabs are file bytes; NUL and
other control bytes are refused. `/int` targets are refused (destroy tier; use
`raw_command` with approval). It does not verify the file after writing.

**Path rule:** must start with `/`; no spaces, control bytes, backslashes, or
`..`/`//` traversal (normalized then rejected). `/int` is destroy-tier and is
refused by the mutate tools.

**Does not:** `storage format`, `storage extract` (destroy; `raw_command`),
binary chunk reads (`storage read chunks`; `raw_command`), `storage timestamp`.
