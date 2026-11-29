# ft-cot-gateway

A tiny Go daemon that bridges a **Meshtastic** LoRa mesh into a **FrostTak / TAK**
server as **Cursor-on-Target (CoT)**. It runs on a Raspberry Pi (or any Linux
box), connects to a Meshtastic node over **USB serial** or **TCP**, and is
**remotely managed by the FrostTak server** — the Pi only stores its server URL,
an API key, and a gateway id; everything else is pushed down live.

```
  Meshtastic node ──USB/TCP──▶  ft-cot-gateway  ──HTTPS──▶  FrostTak server
   (LoRa mesh)                   (this daemon)    CoT XML    (TAK / ATAK)
       ▲                              │  ▲
       │  position / text /           │  │  remote config (poll)
       │  nodeinfo / telemetry        │  │  register + heartbeat
       └──────────────────────────────┘  └── POST /api/cot (raw CoT XML)
```

- Mesh **positions** become CoT **PLI** (`a-f-G-U-C`) markers.
- Mesh **text messages** become CoT **GeoChat** (`b-t-f`) in *All Chat Rooms*.
- The server controls connection type, callsign prefix, group, stale windows,
  and poll/heartbeat intervals remotely and the daemon applies them live
  (reconnecting the radio if the connection settings change).

## One-shot install (via FrostTak UI)

FrostTak serves a templated installer with your key already baked in. On the Pi:

```bash
curl -fsSL "https://<your-frosttak>/api/gateways/<gateway-id>/install.sh?token=<install-token>" | sudo sh
```

That writes `/etc/ft-cot-gateway/config.yaml`, installs the binary to
`/usr/local/bin`, and enables the `ft-cot-gateway` systemd service.

### Manual install (reference script)

`deploy/install.sh` is the standalone reference copy. It expects three env vars:

| Env var             | Meaning                                   |
| ------------------- | ----------------------------------------- |
| `FTTAK_SERVER`      | FrostTak base URL, e.g. `https://host`    |
| `FTTAK_API_KEY`     | Gateway API key (`ftk_...`)               |
| `FTTAK_GATEWAY_ID`  | Stable id for this gateway                |

Optional: `FTTAK_VERSION` (release tag, default `latest`), `REPO` (default
`mattronix/ft-cot-gateway`).

```bash
FTTAK_SERVER=https://tak.example.com \
FTTAK_API_KEY=ftk_xxxxxxxx \
FTTAK_GATEWAY_ID=pi-meshgw-01 \
sudo -E bash deploy/install.sh
```

It detects the CPU (`aarch64` / `armv7l` / `x86_64`), downloads the matching
release binary, creates a dedicated unprivileged `ft-cot-gateway` user (in the
`dialout` group for serial access), and starts the service.

## Build from source

Requires Go 1.22+.

```bash
make build            # local binary ./ft-cot-gateway
make dist             # static linux/arm64, armv7, amd64 into ./dist
make run              # build + run with ./config.yaml
```

All release builds are `CGO_ENABLED=0` static binaries
(`-ldflags "-s -w"`); the serial driver (`go.bug.st/serial`) is pure Go.

## Run

```bash
ft-cot-gateway --config /etc/ft-cot-gateway/config.yaml
ft-cot-gateway --once        # dry run: print CoT XML to stdout, do not POST
ft-cot-gateway --version
```

- `--config` path to `config.yaml` (default `/etc/ft-cot-gateway/config.yaml`).
- `--once` dry-run mode: connect to the radio and print generated CoT XML to
  stdout instead of registering / heart-beating / POSTing. Handy for verifying a
  radio link and the CoT mapping.

## Config

### Local `config.yaml`

The only on-disk settings (see `config.example.yaml`):

```yaml
server: "https://tak.example.com"
apiKey: "ftk_xxxxxxxx"
gatewayId: "pi-meshgw-01"
```

### Remote config (served by FrostTak)

Fetched from `GET {server}/api/gateways/config` every `configPollSeconds` and
applied live. Shape (all fields optional; sensible defaults applied if the
server returns 404 / empty):

```json
{
  "connection": "usb",            // "usb" | "tcp"
  "devicePath": "/dev/ttyUSB0",   // "" = auto-detect
  "tcpHost": "192.168.1.5",
  "tcpPort": 4403,
  "channel": "_MESH_",            // informational; may be null
  "callsignPrefix": "MESH-",
  "cotType": "a-f-G-U-C",
  "staleSeconds": 300,
  "heartbeatSeconds": 30,
  "configPollSeconds": 60,
  "forwardText": true,
  "groupName": "Cyan",
  "groupRole": "Team Member"
}
```

Defaults when absent: `connection=usb`, device auto-detected, `tcpPort=4403`,
`callsignPrefix=MESH-`, `cotType=a-f-G-U-C`, `staleSeconds=300`,
`heartbeatSeconds=30`, `configPollSeconds=60`, `forwardText=true`,
`groupName=Cyan`, `groupRole=Team Member`.

Changing `connection` / `devicePath` / `tcpHost` / `tcpPort` triggers an
automatic radio reconnect.

## Server API contract

| Call                                        | Purpose                                             |
| ------------------------------------------- | --------------------------------------------------- |
| `POST /api/gateways/register`               | `{"type":"meshtastic","version":..,"host":..}`      |
| `GET  /api/gateways/config`                 | remote config (above); 404/empty ⇒ defaults         |
| `POST /api/gateways/heartbeat`              | `{"status":"online","version":..,"detail":{...}}`   |
| `POST /api/cot`                             | raw CoT XML body; server derives channel from key   |

All requests send `X-API-Key: <apiKey>`. Heartbeat `detail` is
`{"connection":"usb|tcp","nodes":N,"connected":bool,"lastError":".."}`.

The server derives the TAK **channel** from the API key principal's grants, so
the daemon just POSTs the XML — it does not tag a channel itself.

## Meshtastic protocol notes

This daemon speaks the Meshtastic **stream API** directly (no third-party
client dependency):

- **Serial:** 115200 8N1. On connect it writes 32 bytes of `0xC3` and waits
  100 ms (wake + resync).
- **TCP:** dials `tcpHost:tcpPort` (default `4403`); sends a `ToRadio{heartbeat}`
  every ~5 minutes.
- **Framing:** each frame is `[0x94][0xC3][len_hi][len_lo][protobuf]` where
  `len` is a big-endian uint16 (max 512). The reader is a state machine: it
  scans for `0x94`; if the next byte is `0xC3` it reads the length + payload and
  unmarshals a `FromRadio`; anything else (e.g. ASCII firmware debug log lines)
  is discarded and logged.
- **Handshake:** after connect it sends `ToRadio{want_config_id=<nonce>}` and
  drains the config dump (`my_info` → own node num; `node_info` × N → seed the
  node DB; config/channels) until `FromRadio{config_complete_id == nonce}`.
  Only then are live `FromRadio{packet}` messages translated.
- **Port numbers handled:** `1` TEXT_MESSAGE_APP → GeoChat; `3` POSITION_APP →
  PLI + node DB update; `4` NODEINFO_APP → callsign update; `67` TELEMETRY_APP →
  battery. Packets from our own node number are ignored.
- **Node id** canonical form is `!%08x` of the uint32 node number.

Protobufs are decoded with a minimal hand-written wire codec (using
`google.golang.org/protobuf/encoding/protowire`) covering only the fields the
gateway needs.

## CoT mapping

**Position → PLI** (`a-f-G-U-C`, `how="m-g"`):

```xml
<event version="2.0" uid="meshtastic-!a4c138b4" type="a-f-G-U-C" how="m-g"
       time="..." start="..." stale="now+staleSeconds">
  <point lat="51.123" lon="4.123" hae="12.0" ce="9999999" le="9999999"/>
  <detail>
    <contact callsign="MESH-Alice"/>
    <__group name="Cyan" role="Team Member"/>
    <takv device="Meshtastic" platform="meshtastic-gateway" os="LoRa" version=".."/>
    <track course="0" speed="0"/>
    <status battery="87"/>
    <precisionlocation geopointsrc="GPS" altsrc="GPS"/>
    <remarks>via mesh; SNR .. RSSI .. hops ..</remarks>
  </detail>
</event>
```

`hae` is the reported altitude in meters (or `9999999` if unknown);
`ce`/`le` are `9999999`.

**Text → GeoChat** (`b-t-f`, `how="h-g-i-g-o"`, stale now+24h). The
`remarks@source` is `BAO.F.ATAK.<senderUid>` and the event uid is
`GeoChat.<senderUid>.All Chat Rooms.<uuid>`:

```xml
<event version="2.0" uid="GeoChat.meshtastic-!a4c138b4.All Chat Rooms.<uuid>"
       type="b-t-f" how="h-g-i-g-o" time="..." start="..." stale="now+24h">
  <point lat="51.123" lon="4.123" hae="0" ce="9999999" le="9999999"/>
  <detail>
    <__chat parent="RootContactGroup" groupOwner="false" messageId="<uuid>"
            chatroom="All Chat Rooms" id="All Chat Rooms" senderCallsign="MESH-Alice">
      <chatgrp uid0="meshtastic-!a4c138b4" uid1="All Chat Rooms" id="All Chat Rooms"/>
    </__chat>
    <link uid="meshtastic-!a4c138b4" type="a-f-G-U-C" relation="p-p"/>
    <remarks source="BAO.F.ATAK.meshtastic-!a4c138b4" to="All Chat Rooms" time="...">hello</remarks>
  </detail>
</event>
```

All dynamic text is XML-escaped. Times are ISO-8601 UTC `2006-01-02T15:04:05Z`.

## systemd

`deploy/ft-cot-gateway.service` runs as the dedicated `ft-cot-gateway` user with
`Restart=always` and `After=network-online.target`, reading
`/etc/ft-cot-gateway/config.yaml`.

```bash
systemctl status ft-cot-gateway
journalctl -u ft-cot-gateway -f
```

## Troubleshooting

- **No serial device found / permission denied** — ensure the Pi user is in the
  `dialout` group (`sudo usermod -aG dialout ft-cot-gateway`) and the node is on
  `/dev/ttyUSB0` or `/dev/ttyACM0`. Set `devicePath` in remote config to pin it.
- **Nothing shows up in TAK** — run `ft-cot-gateway --once` to confirm CoT is
  generated; check the API key's channel grants on the server; watch
  `journalctl` for `cot: HTTP ...` errors.
- **Handshake timed out** — the node may be mid-boot or the baud/port is wrong;
  the daemon auto-retries with backoff. For TCP, confirm the node's WiFi/TCP API
  is enabled on port 4403.
- **Firmware debug noise** — stray non-frame lines from the node are logged as
  `meshtastic[fw]: ...`; they are harmless.
- **Wrong callsigns** — callsigns come from the node's `NODEINFO`; until a node
  broadcasts its user info the gateway falls back to its short name or `!hexid`.

## License

MIT — see [LICENSE](LICENSE).
