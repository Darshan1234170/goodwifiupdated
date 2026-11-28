# goodwifiupdated

An updated snapshot of the **BW16 Wi-Fi security teaching lab**: a single RTL8720DN board hosts a browser dashboard that demonstrates beacon flooding, deauthentication and disassociation against equipment you are authorized to test, with the matching defenses explained alongside each exercise.

> Authorized bench use only. Never direct deauth/disassoc traffic at networks or devices you do not own or have explicit permission to test.

## What is in this repository

- `goodwifiupdated.ino` — complete Arduino sketch: AP + HTTP dashboard, concurrent-mode scanner, raw 802.11 management-frame injection, timed bursts and auto-return to the control channel.

## Lessons

1. **Beacon flood** — forge 2–40 cloned/look-alike SSIDs and watch how a client builds its network list.
2. **Deauthentication** — send a timed management-frame burst at your own router and watch a client disconnect.
3. **Disassociation** — demonstrate the related subtype and confirm that the same mitigation applies.

Each exercise includes on-screen guidance: beacons are unauthenticated by design, while 802.11w / Protected Management Frames (mandatory in WPA3) stop forged deauth and disassoc frames.

## Running it

1. Install the BW16 / RTL8720DN board support in Arduino IDE or PlatformIO.
2. Flash `goodwifiupdated.ino` to the board.
3. Join the board's control network (`goodwifi` / `ethicaluse`).
4. Open <http://192.168.1.1> and work through the lessons in order.

## Legal notice

Deauth and disassoc are denial-of-service frames. Use this only on an isolated bench with hardware you own or have explicit authorization to test.

## Credits

Low-level frame transmission is adapted from the MIT-licensed Evil-BW16 project by 7h30th3r0n3.
