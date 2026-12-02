# Qubo "Deftun" / INATAN BLE lock protocol

This is the Bluetooth Low Energy protocol used by the Qubo (Hero Electronix) smart door locks
that pair over Bluetooth, reverse-engineered from the Qubo Android app (`com.hero.iot`). It
covers the "Essential / Elite / Select / Prima / Alpha" family, which the app calls the
**Deftun** lock type and drives through its **INATAN** BLE SDK.

Models that use this protocol (the app's `AppConstants`). Only **HLM02** has actually been
tested; the rest share the same Deftun code path in the app and should work, but are unconfirmed.
If you try one, please open an issue to report whether it worked.

| Model | Name | Status |
|-------|------|--------|
| HLM02 | Smart Door Lock Essential | Tested, working |
| HLM03 | Smart Door Lock Select | Untested (same protocol) |
| HLM04 | Smart Door Lock Elite | Untested (same protocol) |
| HLM05 | Smart Door Lock Prima | Untested (same protocol) |
| HLM07 | Smart Door Lock NXTGEN Elite M7 | Untested (same protocol) |
| HLM08 | Smart Door Lock Alpha Gold | Untested (same protocol) |
| HLM09 | Smart Door Lock Select Gold | Untested (same protocol) |
| HLM10 | Smart Door Lock Essential Gold | Untested (same protocol) |

The Wi-Fi locks (HLW01, HLM01) and the camera doorbells use a different protocol and are **not**
covered here.

## GATT layout

| Role | UUID |
|------|------|
| Service | `0000fee0-0000-1000-8000-00805f9b34fb` |
| Write (app -> lock) | `0000fee2-...` |
| Notify (lock -> app) | `0000fee1-...` |

Note that write and notify are the reverse of what the UUID numbering suggests.

## Frame format

```
HDR  CMD  DATA...  LRC  SUM
```

- `LRC` = XOR of every byte from `HDR` through the end of `DATA`.
- `SUM` = 8-bit sum of the same range.
- Both are computed over the **plaintext** frame.

`HDR` is either:

- **`0xF0`** - the whole frame is plaintext (used for handshakes and reading records).
- **`0xF1`** - `DATA` is exactly 16 bytes and is replaced, on the wire, by
  `AES-128-ECB-decrypt(key, DATA)`. The app opens its AES cipher in **decrypt** mode even for
  outgoing frames; the lock's firmware runs the matching encrypt step to recover the plaintext.
  The `LRC`/`SUM` are computed on the plaintext, before the AES substitution, and travel in the
  clear after the 16 ciphertext bytes.

## The key

The 16-byte AES key is rebuilt for **every** command from a per-session nonce:

```
key = comm_key_digits(8 bytes) + nonce(4 bytes) + (~nonce)(4 bytes)
```

- `comm_key` is an 8-digit number the Qubo app generated with `java.util.Random` when the lock
  was first paired. Each digit becomes one raw byte `0x00`-`0x09`.
- A factory / unpaired lock uses the comm key `"FFFFFFFF"`, which maps to eight `0xFF` bytes
  (the literal `0xFF`, not the digit).
- `nonce` is 4 bytes the lock hands out at the start of every exchange.

Because the comm key is only 8 decimal digits (10^8 possibilities) and the lock will hand its
nonce and an encrypted reply to **any** BLE client with no authentication, the key can be
recovered offline in seconds on a PC with AES-NI. See [`tools/crack_key.c`](../tools/crack_key.c)
and [`tools/crack_key.py`](../tools/crack_key.py). This is a weakness in the lock's design, not
in this project.

## Commands

All multi-byte values are big-endian hex. "plain"/"enc" is the `HDR` (`0xF0`/`0xF1`).

| CMD | Dir | Kind | Meaning |
|-----|-----|------|---------|
| `10` | -> | plain | Get nonce ("encrypted serial number"). Reply: 17 bytes, `nonce = reply[11:15]`, `battery% = reply[8]`. |
| `15` | -> | enc | Sync time. Payload: `yy mm dd HH MM SS weekday` (BCD, Sun=0) + `FF*5` + nonce. |
| `20` | -> | enc | Unlock. Payload: `00` + userId(5B, app sends `1111111111`) + userNo(1B) + `FF*5` + nonce. |
| `1D` | -> | plain | How many un-uploaded event records are queued. Reply: `f0 00 <count:2> lrc sum`. |
| `1E` | -> | plain | Read records. Payload `00 00 01 <n>`; lock streams up to 12 records back. |
| `1F` | -> | enc | Clear the `n` records just read. Payload `00 <n>` + `FF*10` + nonce. |
| `27` | -> | plain | Read admin password (reply is AES-encrypted; handy for key recovery). |

A reply of the form `f0 00 f0 f0` (4 bytes, `reply[1] == 0x00`) means **success**.

### Unlock sequence

```
app -> lock:  F0 10 ...            (ask for nonce)
lock -> app:  17 bytes             (nonce + battery)
app -> lock:  F1 15 <enc time>     (sync time)
lock -> app:  f0 00 f0 f0          (ok)
app -> lock:  F1 20 <enc unlock>   (open)
lock -> app:  f0 00 f0 f0          (ok -> bolt retracts)
```

### Event record format

Each 16-byte record returned by `1E`:

```
f0 00  <type>  <info:5>  <yy mm dd HH MM SS : BCD 6>  lrc sum
```

`type` identifies how the door was opened, and `info[2]` (the 3rd info byte) is the
fingerprint/PIN/card slot number:

| type | meaning |
|------|---------|
| `01` | PIN |
| `02`, `04` | Card |
| `03` | Fingerprint |
| `05` | App / Bluetooth |
| `06` | Offline PIN |
| `0B` | Admin PIN |
| `10`, `11` | Alarm |
| `12` | Lockdown (lock locked itself after too many wrong tries; slot `FF`) |

The lock keeps these in a queue that the app drains and clears on each connection. Once you read
and clear them from Home Assistant, they no longer appear in the Qubo app's history.

## Credits

Worked out by reading the decompiled Qubo Android app. Field names in the source comments (e.g.
`p008a6.b`, `p008a6.c`) refer to classes in that app so the mapping can be re-checked.
