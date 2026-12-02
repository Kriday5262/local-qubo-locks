# Qubo smart lock in Home Assistant (over an ESP32, no cloud)

Control a Bluetooth **Qubo / Hero Electronix smart door lock** from **Home Assistant** using a
cheap **ESP32** as a local bridge. Unlock the door, read the battery, and see who opened it
(fingerprint, PIN, card or app) with notifications - all locally, with no Qubo cloud account
and without the Qubo phone app for day-to-day use.

![Architecture](docs/images/architecture.png)

The ESP32 sits inside, within Bluetooth range of the lock, runs [ESPHome](https://esphome.io),
and speaks the lock's own Bluetooth protocol (worked out from the Qubo Android app - see
[docs/PROTOCOL.md](docs/PROTOCOL.md)). Home Assistant talks to the ESP32 over Wi-Fi like any
other ESPHome device, so the lock shows up as a normal lock entity plus a battery sensor.

## Tested locks

| Model | Name | Status |
|-------|------|--------|
| **HLM02** | Smart Door Lock Essential | **Tested, working** |
| HLM03 / 04 / 05 / 07 / 08 / 09 / 10 | Select / Elite / Prima / NXTGEN / Alpha / Select Gold / Essential Gold | Untested - same Bluetooth protocol, should work |

Only the **HLM02** has been tried on real hardware. The other models use the same "Deftun"
protocol in the Qubo app (see [docs/PROTOCOL.md](docs/PROTOCOL.md)), so they are expected to
work, but nobody has confirmed them yet. If you test one, please open an issue to say whether it
worked - I will update this table.

The Wi-Fi locks (HLW01, HLM01) and the camera doorbells use a different protocol and are **not**
supported.

> **Heads up on security.** This works because the lock gives its nonce and an encrypted reply
> to any nearby Bluetooth device with no authentication, and its key is only 8 digits. That is a
> real weakness in the lock itself - anyone in Bluetooth range with these tools could recover the
> key. This project does not create that weakness, but it does rely on it. Decide for yourself
> whether that is acceptable for your door.

---

## What you get

- A **Front door** lock entity in Home Assistant (unlock opens the door; the lock re-locks itself).
- A **battery** sensor read straight from the lock.
- Optional: a **"who opened the door"** layer (name + profile picture), a notification on every
  opening, and a security alert when the lock locks itself after too many wrong attempts
  (see [homeassistant/front_door_lock.yaml](homeassistant/front_door_lock.yaml)).

## What you need

- A Bluetooth Qubo lock (HLM02 or another Deftun model).
- An **ESP32** dev board (any common ESP32, ~$5) and a USB cable + USB power near the door.
- Home Assistant and [ESPHome](https://esphome.io) (the ESPHome add-on or CLI).
- A PC with a C compiler for the one-time key recovery (any Linux/Mac; Windows via WSL).

---

## Steps

### 1. Flash the ESP32

1. Copy the example config files and fill them in:
   ```bash
   cd firmware
   cp secrets.yaml.example secrets.yaml      # your Wi-Fi + random passwords
   cp qubo_key.h.example   qubo_key.h        # leave as FFFFFFFF for now
   cp qubo_users.h.example qubo_users.h      # optional, leave as-is for now
   ```
2. Flash it (USB for the first flash, Wi-Fi after that):
   ```bash
   esphome run qubo-lock.yaml
   ```
   On first boot the device starts a **Qubo-Lock-Setup** Wi-Fi hotspot; join it from your phone
   and pick your 2.4 GHz network. The lock itself does not need to be touched.

### 2. Find your lock's Bluetooth address

With the ESP32 running near the lock, check its logs (`esphome logs qubo-lock.yaml`). It scans
for the lock and logs advertisements. Your lock advertises as **`QBOxxxxxxxxxx`**. Put its MAC
address into `lock_mac:` at the top of `qubo-lock.yaml` and re-flash.

A quick way to find it from any Linux box with Bluetooth:
```bash
bluetoothctl --timeout 15 scan le    # look for a name starting with QBO
```

### 3. Recover the lock's key

The lock's 8-digit key was set by the Qubo app when you paired it. It is never sent to Qubo's
servers, so it has to be recovered locally. With the ESP32 connected to the lock:

```bash
cd tools
pip install aioesphomeapi
python3 crack_key.py <esp32-ip-or-hostname> <your-esphome-api-key>
```

This presses the bridge's read-only **Probe** button, collects a few encrypted replies from the
lock, and brute-forces all 100 million candidates in a few seconds. It prints your 8-digit key.
Nothing leaves your network.

Put the key in `firmware/qubo_key.h`:
```c
#define QUBO_KEY "12345678"
```
and re-flash (`esphome run qubo-lock.yaml`). The bridge refuses to send any unlock command while
the key is still `FFFFFFFF`, so until this step it can only read battery and history.

![Unlock sequence](docs/images/unlock-sequence.png)

### 4. Add it to Home Assistant

Home Assistant auto-discovers the ESPHome device (**Settings -> Devices & services ->
Discovered**). Add it and enter the API key from your `secrets.yaml`. You now have a **Front
door** lock and a **battery** sensor.

Test the unlock while standing at the door. The first unlock does nonce -> sync time -> open,
exactly like the Qubo app.

### 5. (Optional) Show who opened the door

Copy [homeassistant/front_door_lock.yaml](homeassistant/front_door_lock.yaml) into your HA
`/config/packages/` folder and follow the comments at the top of that file. It adds a "who
opened it" sensor with the person's photo, a notification on every opening, and a security
alert. Each unknown fingerprint/PIN/card asks "who is this?" the first time it is used so you
can link it to a person.

To show names in the ESPHome logs and events too, fill in slot numbers in
`firmware/qubo_users.h` and re-flash.

---

## How it works

- The ESP32 keeps a persistent Bluetooth connection to the lock (so unlocks are fast and
  fingerprint events arrive within seconds). It pings the lock every few seconds, which doubles
  as checking the lock's event queue.
- Every command rebuilds the AES key from a fresh nonce, runs AES-128 on the ESP32, and verifies
  the lock's reply.
- Opening events are read out of the lock's history queue, sent to Home Assistant as
  `esphome.qubo_lock_event` events, and cleared from the lock.

Full details, including the frame format and every command, are in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## Notes and limitations

- **2.4 GHz only** - the ESP32 does not do 5 GHz Wi-Fi.
- **Bluetooth range matters.** The lock's radio is in the inside unit; put the ESP32 within a
  metre or so, nothing metal in between.
- **Battery.** Staying connected uses some lock battery. The battery sensor lets you watch it; if
  it drops too fast, switch to on-demand mode (see the comments in `qubo-lock.yaml`).
- **The Qubo app** can't connect over Bluetooth while the ESP32 holds the link, and once Home
  Assistant drains the lock's history those events no longer show in the Qubo app.
- **Re-pairing the lock** in the Qubo app changes the key; just re-run step 3.
- There is no remote "lock" command - the lock re-locks itself, like with a fingerprint.

## Repository layout

```
firmware/     ESPHome config + the protocol implementation (qubo.h)
tools/        crack_key.py / crack_key.c - local key recovery
homeassistant/  optional "who opened the door" package
docs/         PROTOCOL.md and diagrams
```

## Credits and license

Protocol reverse-engineered from the Qubo Android app for personal interoperability. Not
affiliated with or endorsed by Hero Electronix / Qubo. "Qubo" is a trademark of its owner and is
used here only to describe compatibility. Licensed under the [MIT License](LICENSE); use at your
own risk on your own lock.
