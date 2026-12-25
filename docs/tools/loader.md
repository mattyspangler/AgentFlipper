# loader tools

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `loader_list` | mutate | bounded | none |
| `loader_open` | app-dependent | bounded (the app keeps running) | `app`, `allow_transmit`, `confirm` |
| `loader_info` | mutate | bounded | none |
| `loader_close` | mutate | bounded | none |

**Tier follows the app, not the verb.** Benign vetted apps (`Clock`, `About`,
`Storage`, …) are mutate; credential/input apps (`Bad-USB`, `U2F`, NFC) are
spoof; RF apps are transmit; an app not in the vetted table is **destroy**
(fail closed). `loader_open` therefore needs approval for anything but benign
apps.

**Does not:** `loader signal` (`raw_command`).
