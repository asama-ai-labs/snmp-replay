# snmp-replay

A read-only SNMP agent that answers from recorded data, for testing pollers and exporters without the device. It replays two kinds of recording, whatever hardware they came from:

- **snmpwalk output**: text saved from net-snmp's `snmpwalk` or `snmpbulkwalk` with numeric OIDs (`-On`, or the default output on a host without MIBs).
- **snmpsim recordings**: `.snmprec` files (`OID|TAG|VALUE`), such as the ones the [LibreNMS](https://github.com/librenms/librenms/tree/master/tests/snmpsim) project publishes.

It answers SNMPv2c GET, GETNEXT and GETBULK and refuses SET. Values keep their SNMP type (Integer32, OCTET STRING, OBJECT IDENTIFIER, IpAddress, Counter32, Gauge32, TimeTicks, Counter64). Recordings load on first use, so a large directory starts instantly.

It was written for the tests of [mibpool](https://github.com/asama-ai-labs/mibpool) and does not depend on it.

## Run

```bash
go run . -data device.walk                 # one recording, community "public", 127.0.0.1:1161
snmpwalk -v2c -c public -On 127.0.0.1:1161 .1.3.6.1.2.1.1
```

`-data` takes a recording file or a directory of recordings. A directory can be served two ways:

```bash
# One port; the community picks the recording, as in snmpsim.
go run . -data ~/recordings -listen 127.0.0.1:1161
snmpwalk -v2c -c cisco/nxos_n3k 127.0.0.1:1161 system

# One port per recording, all with community "public".
go run . -data ~/recordings -base-port 24001 -map ports.txt
```

A recording's name is its path under the directory without the extension (`cisco/nxos_n3k`). `-map FILE` writes one `<port> <name>` line per recording, so a script can find them.

| Flag | Default | |
|------|---------|---|
| `-data` | none, required | A recording file, or a directory searched for `.snmprec`, `.walk` and `.txt` files. Directories starting with `.` are skipped. |
| `-listen` | `127.0.0.1:1161` | Address for a single file, or for a directory in community-selects mode. |
| `-community` | `public` | Community for a single file and for `-base-port`. |
| `-base-port` | off | Give each recording its own port from this one. |
| `-host` | `127.0.0.1` | Listen host with `-base-port`. |
| `-map` | off | Write the `<port> <name>` list here. |

From a checkout that has this as a submodule (mibpool does): `git submodule update --init snmp-replay`, then `go run -C snmp-replay . -data ...`.

## Recording formats

### snmpwalk text

Save the output of a walk:

```bash
snmpwalk -v2c -c public -On 192.0.2.10 .1.3.6.1 > device.walk
```

Each line is `<numeric OID> = <TYPE>: <value>`. These are read:

```text
.1.3.6.1.2.1.1.1.0 = STRING: "Example OS 1.0"
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.99999.1
.1.3.6.1.2.1.1.3.0 = Timeticks: (8123456) 22:33:54.56
.1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)
.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 02 00 00 00 00 01
.1.3.6.1.2.1.2.2.1.10.1 = Counter32: 4294967290
.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 18446744073709551615
```

- OIDs may start with `.`, with `1.`, or with `iso.` (what net-snmp prints without MIBs).
- A value that wraps onto the next line (a multi-line string, a long `Hex-STRING`) is joined to the line before.
- A line with no `TYPE:` prefix is read as an integer if it looks like one, as `0x…` bytes if it starts with `0x`, and as a string otherwise.
- `#` lines and blank lines are ignored. UTF-16 files (PowerShell redirection) are detected.
- Lines with a symbolic OID (`SNMPv2-MIB::sysDescr.0`), `No Such Object` lines and `Opaque` or `Network Address` values cannot be replayed. They are skipped, and one warning counts them. Walk with `-On` so every OID is numeric.
- If an OID appears twice, the first value wins.

### snmpsim recordings

`.snmprec` files use `OID|TAG|VALUE`, with the SNMP type in the tag and a trailing `x` for hex values. Lines that use snmpsim variation modules (`2:numeric`) are skipped, with one warning.

## Tests

```bash
go test ./...
```

`testdata/` holds small synthetic recordings (not from a real device) in both formats. A test checks that the same data recorded either way replays identically.
