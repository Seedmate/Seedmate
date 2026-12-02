# Setting up a new QR scanner (GM861)

A GM861 comes from the factory at 9600 bps and reading on its own, with no
trigger; the firmware talks to it at 115200 bps in command triggered mode.
Every new sensor is set up once, mounted on the device, with two setting
codes of the manual ("GM861S GM861S-LED Barcode reader module User Manual"
V1.2.4, a copy in `docs/datasheets/GM861S_User_Manual_V1.2.4.pdf`):

1. Power the device on: the factory sensor reads by itself, nothing else is
   needed (the firmware cannot talk to it yet, so it leaves it alone).
2. Scan **115200bps** (section 2.1, "Baud Rate Settlement").
3. Scan **POS Mode** (section 3.5): command triggered mode, serial port, no
   start-up tone, no end character. **It must be the last one**: in command
   triggered mode the sensor stops reading on its own.
4. **Power the device off and on** before using the scanner. Without it the
   sensor answered late or not at all to the first scans (seen on
   2026-11-17 with a new sensor).

The codes are saved in the sensor's flash.

From then on the firmware closes the setting codes before every scan
(zone bit 0x0003 bit 1, in the sensor's RAM, `gm861_lock_setting_codes()`):
a QR on a screen or a sticker can no longer change the sensor. The price: a
sensor already set up cannot be set up again with codes while it is on a
device with this firmware; it would need a service screen or build (the
test build of `GM861_SETUP_TEST` in `app_defs.h`).

Before every scan the firmware also sets RAW OUTPUT in the sensor's RAM
("Output Data code format RAW OUTPUT" of section 6.5) and reads it back: zone
bit 0x00BC bit 3, which the manual does not list; found on 2026-12-02 with
the zone bit dump of the test build, scanning the RAW OUTPUT code on a sensor
that never had it: 0x00BC went from 0x00 to 0x08 and nothing else changed
(0x000D reads 0xA0 with and without it). RAW OUTPUT takes precedence over
the output encoding of 0x000D: with it set, the GBK and UTF8 codes neither
clear it nor change the bytes (checked on 2026-12-02). From the factory the sensor transcodes byte
mode data it takes for Shift-JIS into GBK: a Compact SeedQR whose bytes form
such pairs would load another seed with no error (found on 2026-12-01). A
sensor that does not keep the bit (one older than manual V1.2.4) is not
trusted with binary codes: a seed QR with a byte over 0x7F is refused
("SCANNER CHANGES BYTES", "USE A STANDARD SEEDQR") and QR READER names such
a code "SCANNER CHANGES BYTES" in yellow. Scanning the RAW OUTPUT code in the
setup is not needed.

## What it should hold afterwards

Zone bits as read on an old and on a new sensor after the setup (manual,
chapter 10), before the firmware closes the setting codes:

| Zone bit | Value | Meaning |
|---|---|---|
| 0x0000 | 0xD5 | Command triggered mode, standard light and aiming, LED on a good read, sound on |
| 0x0003 | 0x00 | Setting codes open in its flash; the firmware sets bit 1 (0x02) in its RAM before every scan |
| 0x0004 | 0x00 | No image stabilization time |
| 0x0005 | 0x05 | 0.5 s between reads |
| 0x0006 | 0x1E | 3.0 s per read |
| 0x000D | 0xA0 | Input encoding AUTO, output GBK, serial port (bit 7 set from the factory) |
| 0x00BC | 0x00 | RAW OUTPUT off (0x08 once its code is scanned); the firmware sets bit 3 in its RAM before every scan |
| 0x002A, 0x002B | 0x1A, 0x00 | 115200 bps |
| 0x0060 | 0x00 | No end character |

The firmware only ever writes the sensor's RAM (the setting codes lock, RAW
OUTPUT, and the animated UR scan, restored on exit), never its flash.
