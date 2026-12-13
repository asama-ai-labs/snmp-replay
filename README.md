# snmp-replay

Read-only SNMP agent that replays snmpwalk output and [snmpsim](https://github.com/etingof/snmpsim) recordings, for testing SNMP pollers and exporters without the hardware. Point it at a directory of recordings with `-data` (see [Simulator mode](#simulator-mode)), or run it with no flags to serve the four rack PDUs recorded in `walks/`. It answers SNMPv2c GET, GETNEXT and GETBULK with community `public` and refuses SET.

It was written for the tests of [mibpool](https://github.com/asama-ai-labs/mibpool), where it is the `snmp-replay` submodule, and it does not depend on mibpool. mibpool's generated modules use auth `public_v2` for it.

## Run

```bash
go run .
```

From a mibpool checkout that has not initialized this submodule:

```bash
git submodule update --init snmp-replay
go run -C snmp-replay .
```

| Port | Device |
|------|--------|
| `:1161` | Panduit E42G05L |
| `:1162` | Panduit P36E09M |
| `:1163` | Raritan PX3-5730-V2 |
| `:1164` | Vertiv Geist IMD3 |

Listens on `127.0.0.1`.

## Export fixtures

`-export` writes `inventory.raw.prom` and `telemetry.raw.prom` for each device and exits. From this directory, mibpool's `fixtures` submodule is `../fixtures`:

```bash
go run . -export ../fixtures/testdata/pdu
```

## Simulator mode

`-data DIR` serves every recording under `DIR` instead of the built-in PDUs:

- `.snmprec`: [snmpsim](https://github.com/etingof/snmpsim) recordings (`OID|TAG|VALUE`), with SNMP types kept (Integer32, OCTET STRING, hex strings, OID, IpAddress, Counter32, Gauge32, TimeTicks, Counter64). Lines that use snmpsim variation modules (`2:numeric`) are skipped with a warning.
- `.walk` and `.txt`: transcripts in the `walks/` format. A value written `STR:…` is always a string.

A recording's name is its path under `DIR` without the extension (`cisco/nxos_n3k`). Recordings load on first use, so a large directory starts instantly.

Two ways to address them:

```bash
# One port; the community picks the recording, as in snmpsim.
go run . -data ~/recordings -listen 127.0.0.1:1161
snmpwalk -v2c -c nxos_n3k-3064pq 127.0.0.1:1161 system

# One port per recording, community "public" (no per-device credentials needed).
go run . -data ~/recordings -base-port 24001 -map ports.txt
```

`-map FILE` writes `<port> <name>` for each recording. mibpool's `test/snmprec/smoke.sh` uses the second form.
