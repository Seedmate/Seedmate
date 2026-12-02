# Datasheets

Manufacturer documents, kept as published (not edited), so anyone can compare
them with the copy on the internet.

## GM861S_User_Manual_V1.2.4.pdf

"GM861S GM861S-LED Barcode reader module User Manual", version V1.2.4, by
Grow Tech: the QR scanner of the device.
SHA-256 `00bd9e04965d45734b221695a810257bf54252dce76fde7e4d4e7ea314777071`.

What the manual does not say, found on the device:

- **RAW OUTPUT is zone bit 0x00BC, bit 3 (0x08).** The setting code
  "Output Data code format RAW OUTPUT" (section 6.5, added in V1.2.4) is not
  in the zone bit table of section 10.6. Found on 2026-12-02 with the zone bit
  dump of the test build (`GM861_SETUP_TEST` in `src/app_defs.h`): scanning the
  code on a sensor that never had it changed 0x00BC from 0x00 to 0x08 and
  nothing else.
- **RAW OUTPUT takes precedence over the output encoding.** With 0x00BC bit 3
  set, scanning "Output Data code format GBK" or "UTF8" does not clear it, and
  a Compact SeedQR still arrives byte for byte (checked on 2026-12-02 with the
  bytes `53 9C 9E D2...`, which GBK used to change).
- **0x000D reads 0xA0 from the factory**, with or without RAW OUTPUT: bit 7 is
  set, although the table gives it as 0.
- Without RAW OUTPUT the sensor transcodes byte mode data it takes for
  Shift-JIS into GBK, so a Compact SeedQR can load another seed with no error.
  The firmware sets RAW OUTPUT in the sensor's RAM before every scan and
  checks it.

The setup of a new sensor and the zone bit values expected are in
`../scanner-setup.md`.
