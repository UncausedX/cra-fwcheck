# Examples (real public firmware configurations)

| Example | Upstream source | License of input files | Report |
|---|---|---|---|
| `esp-matter-light` | [espressif/esp-matter `examples/light`](https://github.com/espressif/esp-matter/tree/main/examples/light) | Apache-2.0 (copied unmodified into `input/`) | [report.md](esp-matter-light/report.md) |
| `tasmota` | [arendst/Tasmota](https://github.com/arendst/Tasmota) (`platformio.ini`, `platformio_tasmota_env32.ini`, `tasmota/my_user_config.h`, development branch, Dec 2026) | GPL-3.0 (not redistributed here; only the report is included) | [report.md](tasmota/report.md) |

Both upstream projects are demos / hobbyist firmware intended to be configured by the user, so these findings
are expected and are **not** vulnerability reports against them. They show what the checker flags when such a
configuration is shipped unchanged in a commercial product sold in the EU.
