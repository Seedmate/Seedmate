# Auditoría de Seguridad Independiente — Seedmate

> Note (2026-12-16): this review was made with an AI language model (LLM), not by an outside person; hence the `_LLM` in the file name. An audit by an outside reviewer, when there is one, will be kept as a separate file.

- **Fecha de auditoría:** 2026-11-20
- **Commit base analizado:** `209c74d` (`Remove the old tutorial and check the backup page against the firmware`)
- **Alcance:** Revisión independiente y ciega (*clean-room*, sin consultar previamente `SW/docs/security-audit.md`) de todo el repositorio:
  - **Bootloader y arranque seguro:** `bootloader/src/*`, scripts de enlace, bits de configuración del MCU, Petit FatFs (`pff.c`, `diskio.c`), sistema de firmas post-cuánticas LMS (`boot_lms.c`, `boot_sha.c`, `SW/signatures/lms_sign.html`, `SIGNATURES.md`).
  - **Criptografía, PRNG y entropía:** `SW/src/crypto/*` (`ecdsa.c`, `bignum.c`, `bip32.c`, `secp256k1.c`, `consteq.c`, `fault_handler*.c`, `segwit_addr.c`, `ripemd160.c`, `aes/*`), `sha256.c`, `sha512.c`, `kdf.c`, `bip85.c`, `nostr.c`, `SSS/shamir.c`, `SSS/memzero.c`, `prng.c`, `sampler.c`.
  - **Bitcoin PSBT, firma y descriptores:** `SW/src/psbt.c/.h`, `SW/src/psbt_sign.c/.h`, `SW/src/descriptor.c/.h` y su integración WYSIWYS en `SW/src/main.c`.
  - **Vault, KEF, SD y ajustes persistentes:** `SW/src/vault.c/.h`, `SW/src/kef.c/.h`, `SW/src/sd_files.c/.h`, `SW/src/settings.c/.h`, `SW/src/fatfs/ffconf.h`.
  - **Parsers de entrada no confiables:** `SW/src/bbqr.c`, `SW/src/fountain.c`, `SW/src/bytewords.c`, `SW/src/ur_encode.c`, `SW/src/tinf/tinflate.c`, `SW/src/QRCode-master/src/qrcode.c`, `SW/src/config/v2/peripheral/uart/plib_uart2.c`.
  - **Aplicación principal y UI:** `SW/src/main.c`, `SW/src/screens.c`, `SW/src/app_defs.h`, `SW/src/app_state.h`, `SW/src/TFT.c`, `SW/src/SPI.c`, `SW/src/snake.c`.
  - **Hardware, compilación, herramientas HTML e higiene del repositorio:** `HW/Processor PCB/sch/Seedmate 2_0 Schematics.PDF`, `configurations.xml`, `*.ld`, `SW/tools/ur_psbt_animator.html`, `SW/docs/validation/firmware_validation.html`.
- **Plataforma objetivo:** `PIC32MM0256GPM036-I/M2` (MIPS32 microAptiv, 256 KB Flash, 32 KB SRAM, sin caché de datos, sin TRNG hardware, sin Elemento Seguro), compilado con Microchip XC32 (`-O1 -DNDEBUG` en app).

---

## 1. Resumen Ejecutivo

Seedmate v2 presenta una arquitectura notablemente cuidadosa para un monedero hardware de código abierto *air-gapped* sobre un MCU de recursos limitados: incorpora firmas de firmware post-cuánticas LMS (RFC 8554), cifrado autenticado AES-256-GCM en el Vault con nonces sintéticos (SIV), validación de descriptores multisig BIP380/BIP67, verificación de firma tras firmar en ECDSA/BIP340, separación de buses SPI (TFT en SPI1 y SD en SPI3), desactivación temporal en RAM de códigos de configuración del escáner GM861S y comprobaciones estadísticas de entropía manual.

Sin embargo, esta auditoría independiente identificó **3 hallazgos Críticos, 18 Altos, 14 Medios y 6 Bajos/Informativos**. Los riesgos más graves se concentran en cinco ejes:

1. **Cadena de confianza del bootloader y protección hardware (`IND-C1`, `IND-C2`, `IND-H3`, `IND-H4`, `IND-H15`, `IND-H16`):** El bit de protección de código `CP = OFF` y las palabras de configuración alternativas borradas (`AFSEC`/`AFICD = 0xFFFFFFFF`), sumados a la ausencia de verificación de integridad de la Flash al arrancar y a la falta de protección anti-rollback (con firmas de producción ya emitidas para builds de test/beta en el repositorio público), permiten ataques físicos *evil-maid* y downgrades silenciosos. Adicionalmente, `UPDATE_FLAG_ADDR` (`0x80007F00`) colisiona con la pila activa de `main()` y la IVT multi-vector del bootloader se solapa con `.boot_ui_data`.
2. **Entropía y manejo de Shamir Secret Sharing (`IND-C3`, `IND-H8`):** Los coeficientes polinomiales de Shamir dependen de un pool de temporizador `TMR1` de 16 bits sin umbral mínimo de pulsaciones, filtrado en pantalla en hexadecimal en `TMR_INPUT` y reutilizado en texto claro por `kef_new_iv()`; además, la UI permite configurar `SSS_K > SSS_N`, lo que provoca pérdida irreversible de fondos.
3. **Ciclo de vida de secretos en SRAM y degradación silenciosa de KEF (`IND-H1`, `IND-H2`, `IND-H10`, `IND-H11`):** `AUTO UNLOAD` muestra `"SEED AND KEYS WIPED"` y espera a `OK` **antes** de ejecutar `secrets_wipe()`, dejando en SRAM todas las claves privadas BIP32, la passphrase y `vault_key`; un truncado `(uint8_t)` al cambiar `AUTO UNLOAD` degrada silenciosamente `KEF ITERATIONS` a 10.000 en Flash; y múltiples funciones criptográficas y de UI dejan copias de claves, nonces y semillas en pila y búferes globales.
4. **Seguridad de memoria en parsers no confiables (`IND-H5`, `IND-H6`, `IND-H18`):** Se detectaron desbordamientos reales de búfer en pila/estructura en `psbt_view_flow()`, `psbt_plan_signing()`, `descriptor_check()` y `qrcode_initBytes()`, lecturas fuera de límites en `psbt_keypath_has_coin()`, `ecdsa_read_pubkey()` (prefijo `0x04`) y `read_cbor_int()`, desbordamientos enteros en `descriptor.c` (`read_uint` y `cbor_skip`), mezcla de RAM residual en `fountain.c`, e inyección de bytes duplicados en la ISR de error de UART2.
5. **Seguridad de transacciones Bitcoin, Vault/KEF y canales laterales (`IND-H7`, `IND-H9`, `IND-H12`, `IND-H13`, `IND-H14`, `IND-H17`):** Inflación de comisiones SegWit v0 sin `NON_WITNESS_UTXO`, bypass del bloqueo `LEGACY NEEDS PREV TX` en inputs ajenos, recorte/ocultación de advertencias críticas en `psbt_confirm_signing()`, cabecera del Vault sin MAC (permitiendo wraparound de `write_counter`, rollback y empalme de registros), TOCTOU por cambio de tarjeta SD en `sd_save_file()`, y ramificaciones/indexación dependientes de secretos en `gf128mul.c`, `ecdsa.c` y `bignum.c`.

### Tabla Resumen de Hallazgos

| ID | Severidad | Subsistemas | Resumen |
|---|---|---|---|
| **IND-C1** | **CRÍTICO** | Bootloader / MCU / HW | `CP = OFF` y palabras alternativas `AFSEC`/`AFICD` borradas (`ACP=OFF`, `AJTAGEN=ON`) con pads ICSP `P1` expuestos |
| **IND-C2** | **CRÍTICO** | Bootloader | Sin verificación de integridad de Flash en el arranque (solo bandera `BOOT_OFFICIAL`) y permiso de firmware sin firma |
| **IND-C3** | **CRÍTICO** | Shamir / Entropía | Pool `sss_entropy_pool` débil basado solo en `TMR1`, impreso en pantalla en `TMR_INPUT` y filtrado por `kef_new_iv()` |
| **IND-H1** | **ALTO** | Ciclo de vida / SRAM | `AUTO UNLOAD` (`idle_recover()`) muestra `"SEED AND KEYS WIPED"` y espera `OK` antes de llamar a `secrets_wipe()` |
| **IND-H2** | **ALTO** | Ajustes / KEF | Cast `(uint8_t)` en `idle_setting_run()` resetea silenciosamente `KEF ITERATIONS` a 10.000 en Flash al cambiar `AUTO UNLOAD` |
| **IND-H3** | **ALTO** | Bootloader / LMS | Sin protección anti-rollback/downgrade y clave LMS de producción usada en builds de test/beta archivados en el repo |
| **IND-H4** | **ALTO** | Bootloader / Linker | `UPDATE_FLAG_ADDR` (`0x80007F00`) sin reservar en linker scripts; colisiona con el stack activo de `main()` |
| **IND-H5** | **ALTO** | Memoria / PSBT / QR | Desbordamientos de búfer en `psbt_view_flow`, `psbt_plan_signing`, `descriptor_check`, `qrcode_initBytes`; lecturas OOB en `psbt_keypath_has_coin` y `ecdsa_read_pubkey` (`0x04`) |
| **IND-H6** | **ALTO** | Parsers / CBOR / Desc | Overflows `uint32_t` en `descriptor.c` (`read_uint`, `cbor_skip`) y lectura OOB de pila no inicializada en `read_cbor_int()` |
| **IND-H7** | **ALTO** | Bitcoin PSBT | Inflación de comisiones SegWit v0 (`WITNESS_UTXO` sin `NON_WITNESS_UTXO`) y bypass de `LEGACY NEEDS PREV TX` con inputs ajenos/ya firmados |
| **IND-H8** | **ALTO** | Shamir UI / Pérdida | `SEL_KN` permite `SSS_K > SSS_N` (pérdida irreversible de semilla) y shares sin autenticación de índice/umbral |
| **IND-H9** | **ALTO** | Criptografía / SC | Canales laterales: ramas sobre clave GHASH `H` en `gf128mul.c`; ECC sin blinding `z`, `pmult[bits>>1]`, `bn_inverse_fast` sobre nonce `k`, BIP340 `aux=0` |
| **IND-H10** | **ALTO** | Cripto / Zeroización | AES-GCM descifra in-place sin borrar texto plano ni `local_tag` en fallo + sin límites en `tag_len`; secretos sin borrar en `sha256`, `sha512`, `aes*`, `psbt_sign` (`ctx`, `sig` Taproot fallida), `eval_poly_block` |
| **IND-H11** | **ALTO** | Ciclo de vida / SRAM | Semillas SD en claro retenidas en `buffer[512]` (`print_SD_preview`, `load_and_verify_sd_slot`); claves previas no borradas en `DERIVE_WORDS` ni cambio de passphrase |
| **IND-H12** | **ALTO** | Vault | Cabecera sector 501 solo con CRC-32: wraparound de `write_counter`, sobrescritura cross-vault, rollback/replay, trasplante entre SDs y sustitución Parte 2 |
| **IND-H13** | **ALTO** | KEF | PBKDF2 por defecto en 10.000 iteraciones (débil frente a GPU offline); tag GCM de 32 bits sin AAD (v20); CTR+SHA256 sin clave maleable (v15) |
| **IND-H14** | **ALTO** | SD / TOCTOU | Intercambio de tarjeta SD durante la confirmación en `sd_save_file()` (y `vault_create()`) puede corromper una tarjeta Seed/Vault |
| **IND-H15** | **ALTO** | Bootloader / Flash | IVT multi-vector solapada por `.boot_ui_data` con interrupciones activas; `hexflash_begin()` borra IVT antes que reset y `fail_app_erased()` puede saltar a app corrupta |
| **IND-H16** | **ALTO** | LMS Signer | `lms_sign.html` permite firmar con índice no pre-registrado en `SIGNATURES.md` y tiene parsing/escaneo frágil (riesgo de reutilización OTS) |
| **IND-H17** | **ALTO** | WYSIWYS / PSBT UI | Desbordamiento vertical en `psbt_confirm_signing()`: advertencias `BURNS BTC` y cross-mode son sobrescritas por `grid_confirm("SIGN")` |
| **IND-H18** | **ALTO** | Parsers / UART2 / Stack | `fountain.c` XOR de RAM residual + sin sesión/dedup; `sampler.c` `seq==0` y `alias_table` sin inicializar; ISR de error UART2 inyecta byte duplicado; pila profunda (~3.5+ KB) con `tinflate` |
| **IND-M1** | **MEDIO** | Bootloader / NVM | `NVMBWP`/`NVMPWP` no verificados por lectura tras bloqueo; `NVMBWP` no bloqueado al inicio del bootloader |
| **IND-M2** | **MEDIO** | Bootloader / HEX | Parser Intel HEX laxo (registros post-EOF con pérdida de hasta 7 B, basura final, `hexRec[3]` previo a validación, discrepancias con `lms_sign.html`) |
| **IND-M3** | **MEDIO** | Bootloader / UI | Pantalla `"UNOFFICIAL FIRMWARE"` (`warn_unofficial()`) omitida si una actualización falla o se cancela antes del borrado |
| **IND-M4** | **MEDIO** | Bootloader / Handoff | Traspaso Bootloader → App incompleto (`SPI1`, `IFS1`, `INTCON.MVEC`, `SPLLCON` con `SPLL` activo, RAM del bootloader sin borrar) |
| **IND-M5** | **MEDIO** | LMS Signer | `lms_sign.html` acepta mnemónicos de 12 palabras (64 bits post-cuánticos) y no borra `SHA_W`/`SHA_S`/`SHA_BLOCK` |
| **IND-M6** | **MEDIO** | MCU / Faults | `FWDTEN = OFF`, bucles SPI sin timeout, manejadores de excepción/`tc_fault_handler`/`stack_check` se detienen sin borrar secretos + `fault_handler_noop.c` en árbol |
| **IND-M7** | **MEDIO** | Bootloader / FatFs | `disk_initialize()` devuelve códigos pares (`6`, `8`) que burlan `& STA_NOINIT` en `pf_mount()`; overflows BPB en `pff.c`; `disk_readp()` sin límites |
| **IND-M8** | **MEDIO** | WYSIWYS / PSBT | `LOCKTIME`/`RBF`, datos `OP_RETURN` y scripts no estándar omitidos en la ruta de `OK`; índices de cambio altos/recepción ocultados; cortocircuito por fingerprint de 4 B |
| **IND-M9** | **MEDIO** | PSBT / Descriptores | Inconsistencias en `psbt.c` (`PSBT_MAP_MAX_ENTRIES` en inserción, bytes finales, `sighash`, `tap_merkle_root`, `ms_wallet_active`) y `descriptor.c` (ramas, `origin_len>4`, `desc_unpack` sin dedup, Base58 no canónico, SLIP-0132) |
| **IND-M10** | **MEDIO** | Primitivas Cripto | `bip85.c` `add_256_mod_n` falla en `res==n`; `aesgcm.c` swap `i==4`/`i==12` y AdEL en IV!=12B; PBKDF2 `iterations==0`; `shamir.c` VLAs y `POLY_DEGREE_MAX` |
| **IND-M11** | **MEDIO** | Zeroización / App | Secretos residuales en pila/RAM (`seed_qr_make`, `draw_*_qr_view`, `qrcode.c`, `scan_rx_ring`, `append_checksum`, `dice_string_buf`, `card_history_*`, `fountain_ram.mixed`, `load_wallet_keys`, `memset`) |
| **IND-M12** | **MEDIO** | Ajustes Flash | `settings.c`: byte KEF `rec[3]` sin complemento, selección de primer slot libre en `scan()`, habilitación incondicional de interrupciones en `nvm_execute()` |
| **IND-M13** | **MEDIO** | SD / FatFs / Wipe | Sin sanitización de nombres FAT LFN, `f_unlink()` silencioso por `sector_budget`, `fs.win` sin limpiar, `sd_write_seed()` sin verificación de lectura, timeout 133 ms en `sd_write_block()`, limitación FTL en `WIPE ALL CARD` |
| **IND-M14** | **MEDIO** | Hardware / PCB | Sin Elemento Seguro ni TRNG hardware; escáner GM861S cerrado en UART bidireccional; sin tamper físico; reloj interno FRC |
| **IND-L1** | **BAJO** | App / UI / Lógica | QR de texto BIP39 mayúsculas roto (`c - 32`); entropía parcial tras fallo QR; `SD_page` sin límite; `bip85_index` desborda `text[24]`; `not_this[26]` sin margen |
| **IND-L2** | **BAJO** | Librerías Cripto | `segwit_addr.c` (`witver < 0`), `bip32.c` (`a < n`), `nostr_keys_run`, `sha256.c` shift con signo, `sha512.c` `curlen >= 128`, `bbqr.c` `n * 5`, `ur_decode_single` |
| **IND-L3** | **BAJO** | Build / Repo | Flags faltantes (`-Wall -Werror`, `-fstack-protector-strong`), `debug_exec_mem` sin `ASSERT`, `SW.zip` (3.4 MB), binarios `.exe`, `mainold.c`, `private*.xml` |
| **IND-L4** | **BAJO** | Endurecimiento | `prng.h` incluido en `main.c`, `boot_lms.c` `memcmp`, `boot_sha.c` contador 32-bit, `hex_flash.c` `NVMKEY = 0` y guardas NVM internos |
| **IND-L5** | **INFO** | Documentación | Discrepancias entre `vault.md`, `kef.md`, `README.md`, `SIGNATURES.md` y la implementación actual |
| **IND-L6** | **INFO** | Herramientas HTML | Revisión de `lms_sign.html`, `ur_psbt_animator.html`, `firmware_validation.html` (CSP estricto, sin XSS, notas operativas de memoria en navegador) |

---

## 2. Hallazgos Críticos (CRITICAL)

### [IND-C1] Protección de Código Flash Desactivada (`CP = OFF`) y Palabras de Configuración Alternativas Sin Programar
- **Severidad:** Crítica
- **Ubicaciones:**
  - `bootloader/src/config/default/initialization.c:91-92`
  - `SW/src/config/v2/initialization.c:91-92`
  - `bootloader/src/config/default/p32MM0256GPM036.ld:63-98`
  - `bootloader/dist/default/production/bootloader.production.hex:2-18` (`0x1FC017D8 = 0xFFFFFFFF`)
  - `HW/Processor PCB/sch/Seedmate 2_0 Schematics.PDF` (conector `P1` `TSW-106-07-T-S`: `MCLR`, `3V3`, `GND`, `PGED1/RB0`, `PGEC1/RB1`)
- **Análisis técnico:**
  ```c
  /*** FSEC ***/
  #pragma config CP =         OFF
  ```
  Además, ninguno de los ficheros `initialization.c` programa las **Alternate Configuration Words** del PIC32MM (`AFDEVOPT`, `AFICD`, `AFPOR`, `AFWDT`, `AFOSCSEL`, `AFSEC` en `0xBFC01744..0xBFC01758`), por lo que en el binario compilado permanecen borradas (`0xFFFFFFFF`, equivalente a `ACP = OFF`, `AJTAGEN = ON`, `AFWDTEN = ON`). Aunque el conector `P1` figura como *"Not mounted"* en el esquemático, los pads ICSP están presentes en la PCB conectados directamente a `PGED1`/`PGEC1`/`MCLR`.
- **Impacto y prerrequisitos:** Un atacante con acceso físico breve (*evil-maid*, interdicción en cadena de suministro o dispositivo robado encendido) y un programador ICSP económico (PICkit/Snap) puede:
  1. Leer íntegramente la Flash y adjuntar un depurador en vivo para volcar SRAM con semillas, passphrases y claves privadas activas.
  2. Parchear selectivamente el firmware de aplicación (`0x1D003000..0x1D03F7FF`) manteniendo intacta la página `BOOT_STATE` (`BOOT_OFFICIAL`), de modo que el bootloader legítimo arranque firmware troyanizado sin mostrar advertencia (amplificado por `IND-C2`).
  3. Incluso si se activara `CP = ON` solo en `FSEC`, un fallo/glitch de lectura de las palabras primarias de configuración haría caer el MCU a las palabras alternativas borradas (`ACP = OFF`, `AJTAGEN = ON`).
- **Remediación:**
  - Activar `#pragma config CP = ON` en los builds de producción del bootloader (puede aislarse con una macro de build `#ifndef SEEDMATE_DEV_UNLOCKED`).
  - Programar explícitamente **todas** las Alternate Configuration Words (`AFSEC` con `ACP = ON`, `AFICD` con `AJTAGEN = OFF`, etc.) en espejo con las primarias.
  - Documentar con transparencia que el PIC32MM no posee fusibles OTP irreversibles (con `CP = ON` un atacante físico aún puede hacer *full chip erase* y grabar un bootloader propio desde cero, pero queda bloqueada la lectura/depuración en vivo y el parcheo selectivo).

---

### [IND-C2] Ausencia de Verificación de Integridad de la Flash en el Arranque y Permiso de Firmware Sin Firma
- **Severidad:** Crítica
- **Ubicaciones:**
  - `bootloader/src/main.c:151-157, 320-325, 364-387`
- **Análisis técnico:**
  ```c
  __attribute__((noinline)) static bool state_known(void) {
      return BOOT_STATE[9] == BOOT_STATE_MAGIC;
  }
  static bool state_official(void) {
      return state_known() && BOOT_STATE[8] == BOOT_OFFICIAL;
  }
  ...
  if (!forced && !no_app && *UPDATE_FLAG_ADDR != MAGIC_WORD_UPDATE) {
      if (!state_official()) warn_unofficial();
      JumpToApp();
  }
  ```
  El bootloader **nunca calcula ni verifica el hash del contenido real de la Flash de la aplicación** (`0x1D003000..0x1D03F7FF`) al arrancar: confía exclusivamente en dos palabras mágicas almacenadas en `BOOT_STATE` (`0x1D002800`). Además, `UPDATE.SIG` firma el SHA-256 del archivo ASCII `UPDATE.HEX` y no la imagen binaria programada en Flash, por lo que el bootloader carece de referencia para verificar el código residente. Por último, una firma inválida o ausente durante el flasheo (`main.c:375-383`) no bloquea la instalación: pulsar `OK` permite grabar y ejecutar código no firmado.
- **Impacto y prerrequisitos:** Con `CP = OFF` (o ante cualquier fallo de bloqueo `NVMPWP`), la modificación de la aplicación en Flash pasa completamente inadvertida en todos los arranques posteriores. Asimismo, corrupción silenciosa de Flash (bit flips) no se detecta antes de ejecutar código criptográfico.
- **Remediación:**
  - Calcular `SHA-256` sobre el rango físico completo de la aplicación (`0x1D003000..0x1D03F7FF`) inmediatamente tras `hexflash_commit()`, grabarlo en `BOOT_STATE` (o firmar un manifiesto que incluya el `flash_sha256` canónico), y recomprobar dicho hash en cada arranque normal (~15–30 ms para 244 KB en PIC32MM) antes de `JumpToApp()`.
  - Ofrecer una compilación de producción en modo estricto que rechace actualizaciones sin firma válida (o exigir una confirmación reforzada y no silenciosa).

---

### [IND-C3] Entropía Débil, Compartida y Filtrada para Coeficientes de Shamir Secret Sharing
- **Severidad:** Crítica
- **Ubicaciones:**
  - `SW/src/main.c:535-536` (`sss_entropy_pool[32]`)
  - `SW/src/main.c:734-742` (`update_entropy_coefficients()`)
  - `SW/src/main.c:823-847` (`expand_sss_coefficients()`)
  - `SW/src/main.c:4144-4156` (`tmr1_init()`)
  - `SW/src/main.c:11231-11243` (`kef_new_iv()`)
  - `SW/src/main.c:11645, 13209, 13235` (`TMR_INPUT`)
- **Análisis técnico:**
  1. **Baja entropía y ausencia de umbral mínimo:** `update_entropy_coefficients()` solo hace XOR del registro de 16 bits `TMR1` (reloj interno FRC, sin ruido ADC pese al comentario en la línea 4144) sobre 2 bytes consecutivos de `sss_entropy_pool[32]` por pulsación. Navegar desde el encendido (o tras un `vault_new_id()` / split previo que vacía el pool) hasta `OPSEC > SHAMIR > SPLIT` y cargar la semilla por QR/SD toma ~6–10 pulsaciones, dejando entre 12 y 20 bytes del pool literalmente en `0x00`. No existe contador mínimo de eventos de entropía antes de `expand_sss_coefficients()`.
  2. **Expansión determinista única para los 5 coeficientes:** `expand_sss_coefficients()` genera todos los coeficientes aleatorios del polinomio (`c1..c5`, hasta 160 bytes) mediante `SHA256(sss_entropy_pool || i)` sin mezclar `_CP0_GET_COUNT()` ni la propia semilla secreta `c0` (*synthetic hedging*).
  3. **Exposición visual directa en pantalla (`TMR_INPUT`):** En el flujo `SHAMIR > SPLIT > SD/QR`, `main.c:11645` captura `TMR1` en el pool, ejecuta un retardo **determinista** `delay_ms(30)` de ciclos fijos y acto seguido `main.c:13209, 13235` lee `time_now = TMR1` y **lo imprime en hexadecimal en la pantalla TFT** (`draw_hex16(...)`). Cualquier cámara o observador obtiene `t_pool ≈ time_now - CONST (mod 65536)` para cada muestra.
  4. **Oráculo offline vía `kef_new_iv()` (`main.c:11231-11243`):** A diferencia de `vault_new_id()` (que borra `sss_entropy_pool` en la línea 10882 explícitamente para evitar reutilización), `kef_new_iv()` calcula el IV público del sobre KEF como `SHA256(sss_entropy_pool || TMR1 || _CP0_GET_COUNT() || counter++ || "KEF IV")[:12]` y **no limpia ni avanza (`ratchet`) `sss_entropy_pool`** (tampoco borra `digest` ni `ctx`). Además, `main.c:846` limpia el pool con un bucle `for` no `volatile` en vez de `memzero()`.
- **Impacto y prerrequisitos:** La seguridad teórico-informacional de Shamir depende totalmente de la impredictibilidad uniforme de `c1..c_{k-1}`. Con un `sss_entropy_pool` de baja entropía (o parcialmente observado en `TMR_INPUT`), un atacante con **2 shares** de un esquema `k`-de-`n` (`k >= 3`) dispone de un oráculo offline de 256 bits (`y_1 ^ f_poly(x_1) == y_2 ^ f_poly(x_2)`) para buscar el estado del pool y recuperar la semilla sin alcanzar el umbral `k`. Incluso con **1 sola share** y un backup KEF emitido en la misma sesión, el IV público de 96 bits actúa como verificador directo del pool.
- **Remediación:**
  - Exigir un contador mínimo de eventos de entropía (p. ej., ≥ 32–64 pulsaciones/dados) mezclando tanto `TMR1` como `_CP0_GET_COUNT()` antes de permitir `expand_sss_coefficients()`.
  - Aplicar *hedging* criptográfico: derivar cada coeficiente con `HMAC-SHA256(sss_entropy_pool, secret_c0 || TMR1 || _CP0_GET_COUNT() || "SSS-COEFF-v1" || i)` para que sean criptográficamente impredecibles incluso ante un pool débil.
  - En `TMR_INPUT` para `cMAIN_SSS`, **no mostrar valores crudos de `TMR1` en pantalla** (mostrar progreso enmascarado).
  - Invocar `memzero(sss_entropy_pool, sizeof(sss_entropy_pool))` (o avanzar el estado con hash de un solo sentido) en `kef_new_iv()` (y borrar `digest` y `ctx`) y reemplazar el bucle de la línea 846 por `memzero()`. Borrar `coefficient_buffers[0..4]` inmediatamente al retornar `sss_split_kofm()`.

---

## 3. Hallazgos Altos (HIGH)

### [IND-H1] `AUTO UNLOAD` (`idle_recover()`) Deja Claves Privadas, Passphrase y `vault_key` en SRAM Mientras Afirma `"SEED AND KEYS WIPED"`
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/main.c:11154-11186` (`idle_recover()`), `SW/src/main.c:11615-11634` (`setjmp`), `SW/src/main.c:4259-4297` (`secrets_wipe()`)
- **Análisis técnico:**
  Al expirar el temporizador de inactividad (`AUTO UNLOAD`), `longjmp(idle_jump, 1)` salta a `main.c:11616`, que llama a `idle_recover()`. Esta función ejecuta `stack_wipe()`, `session_wipe()` y `vault_close()`, dibuja `"SEED AND KEYS WIPED"` en verde (`line 11182`) y **se bloquea indefinidamente en `while (wait_any_key() != OK_BT) { }` (`line 11184`)**. Sin embargo, `secrets_wipe()` y el borrado de `word`/`result` solo se ejecutan **después** de que `idle_recover()` retorna (`main.c:11617-11630`, vía `transition_to_main()`).
- **Impacto:** Mientras el dispositivo permanece desatendido mostrando `"SEED AND KEYS WIPED"`, permanecen intactos en SRAM: `wallet_root` (clave privada maestra + chain code), `bip84_passphrase`, todos los nodos derivados (`bip84_coin_node`, `bip84_account_node`, `bip84_receive_node_cache`, `bip84_change_node_cache`, `ms_*_node*`), `vault_key` (clave AES-256-GCM del Vault), `ms_wallet`, `word_ring`, `word`, `result` y las xpubs/zpubs cacheadas.
- **Remediación:** Invocar `secrets_wipe()`, `memzero(word, sizeof(word))`, `memzero(result, sizeof(result))` y `stack_wipe()` **antes** de mostrar el mensaje y esperar a `OK_BT`.

---

### [IND-H2] Cambiar `AUTO UNLOAD` Degrada Silenciosamente `KEF ITERATIONS` a 10.000 en Flash
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/main.c:8350` (`idle_setting_run()`), `SW/src/main.c:14542-14548`, `SW/src/settings.h:51-55`
- **Análisis técnico:**
  ```c
  // SW/src/main.c:8350
  setting_pending = (uint8_t)((settings_flags_now() & ~SETTING_IDLE_MASK) | idle_field((uint8_t)sel));
  ```
  `settings_flags_now()` devuelve un `uint16_t` cuyo byte alto (`0xFF00`) almacena `kef_steps` (`1..30`, de 10.000 a 300.000 iteraciones). El cast residual a `(uint8_t)` pone a cero el byte alto (`0x00xx`). Al confirmar y guardar en Flash, `SETTING_KEF_STEPS(0x00xx)` evalúa `(uint8_t)(~0x00 + 1u) = 0`, que `kef_steps_from()` reemplaza por `1` (**10.000 iteraciones**).
- **Impacto:** Cualquier usuario que endurezca `KEF ITERATIONS` (p. ej., a 100.000 o 300.000) y posteriormente modifique `AUTO UNLOAD` sufre una reducción silenciosa de hasta **30×** en la resistencia offline de sus copias cifradas KEF.
- **Remediación:** Cambiar el cast en `SW/src/main.c:8350` de `(uint8_t)` a `(uint16_t)`. Añadir un test unitario en `SW/test/settings/` que verifique la preservación del byte alto al cambiar cada ajuste del byte bajo.

---

### [IND-H3] Ausencia de Protección Anti-Rollback y Clave LMS de Producción Usada en Builds Test/Beta Públicos
- **Severidad:** Alta
- **Ubicaciones:** `bootloader/src/main.c:159-166, 367, 397`, `bootloader/src/boot_lms.c:16-24, 60-119`, `SW/signatures/SIGNATURES.md:124-127`, `SW/signatures/000_*/`, `SW/signatures/001_*/`
- **Análisis técnico:**
  El bootloader valida la firma LMS (`q < 1024`), pero no almacena ni exige monotonicidad del índice `q` ni de una época de seguridad/versión; `main.c:397` borra `BOOT_STATE_PHYS` al iniciar cada actualización sin conservar estado previo. Peor aún, `SIGNATURES.md:126-127` confirma que ya existen dos firmas válidas hechas con la **clave de producción (`boot_lms_public_key`)** sobre builds de prueba y beta pre-auditoría (`q = 0`: `v2.0b1` con `BOOT_LOCK_TEST` temporal; `q = 1`: `v2.0-beta17112026`), cuyos `UPDATE.HEX` y `UPDATE.SIG` están publicados en el repositorio.
- **Impacto:** Un atacante físico (vía `OK + BACK`) o que sustituya archivos en la SD puede degradar cualquier Seedmate futuro a los builds de test `q=0`/`q=1` o a cualquier versión anterior con vulnerabilidades conocidas; el bootloader mostrará `"OFFICIAL FIRMWARE / SIGNATURE VERIFIED"` en verde y arrancará sin advertencias.
- **Remediación:**
  - Introducir un contador/época mínima de seguridad monotónica (`min_security_epoch`) en una página Flash de solo avance (o log append-only protegido por el bootloader) verificada contra un encabezado autenticado del firmware.
  - Rotar la clave LMS de producción antes de la versión final (ya que `q=0` y `q=1` firmaron builds de test) y usar siempre una clave separada para QA/betas.

---

### [IND-H4] Colisión de `UPDATE_FLAG_ADDR` (`0x80007F00`) con la Pila Activa de `main()`
- **Severidad:** Alta
- **Ubicaciones:**
  - `bootloader/src/main.c:48, 320, 328`
  - `SW/src/main.c:142, 14596`
  - `bootloader/src/config/default/p32MM0256GPM036.ld:20, 77` & `bootloader.production.map:266` (`stack 0x80008000`)
  - `SW/src/config/v2/p32MM0256GPM036.ld:62`
- **Análisis técnico:**
  Ambos scripts de enlace asignan toda la SRAM a `kseg0_data_mem` (`0x80000000`, `LENGTH = 0x8000`, fin en `0x80008000`) situando `_stack` en `0x80008000` creciendo hacia abajo. `UPDATE_FLAG_ADDR = 0x80007F00` está solo 256 bytes por debajo del tope de pila sin exclusión en el linker. En la aplicación, `main()` reserva >450 bytes de variables locales en su propio marco (`sh1..sh9`, `word`, `result`, etc.), por lo que `0x80007F00` cae **dentro del stack frame activo de `main()`**. Asimismo, en el bootloader `main()` ejecuta `SYS_Initialize()` y `forced_update_requested()` antes de leer `*UPDATE_FLAG_ADDR`, sin comprobar `RCONbits.SWR`.
- **Impacto:** Escribir `*UPDATE_FLAG_ADDR = MAGIC_WORD_UPDATE` corrompe memoria activa de la pila justo antes del reinicio (riesgo de fallo ante cambios de compilador/optimización), y en el bootloader el arranque puede sobrescribir o leer basura de SRAM en frío como bandera de actualización.
- **Remediación:** Reducir `kseg0_data_mem` a `LENGTH = 0x7FF0` en ambos scripts de enlace, colocar una sección `NOLOAD` dedicada en `0x80007FF0..0x80007FFF` con pareja `magic` + `~magic`, y exigir `RCONbits.SWR == 1` en el bootloader.

---

### [IND-H5] Desbordamientos de Búfer y Lecturas Fuera de Límites desde Entradas No Confiables (PSBT, Descriptores, QR, Claves)
- **Severidad:** Alta
- **Ubicaciones:**
  1. **Desbordamiento de pila en `psbt_view_flow()` (`SW/src/main.c:5639, 5695-5697`):** `char label[FLOW_BLOCKS][10]` tiene capacidad para 9 caracteres + NUL. Con `psbt->output_count >= 1003` (cabe en el búfer BBQr de 11,9 KB y supera `psbt_parse()`), `"+1000 MORE\0"` escribe **11 bytes** en un búfer de 10.
  2. **Desbordamiento de estructura en `psbt_plan_signing()` (`SW/src/main.c:6508, 6716-6718`):** `plan->refuse_text` mide 24 bytes; `"SWITCH TO ACCOUNT "` (18 B) + índice de cuenta de hasta 10 dígitos (`2147483647`) + NUL = **29 bytes** (desborda 5 bytes sobre `plan->send`).
  3. **Desbordamiento de pila en `descriptor_check()` (`SW/src/main.c:6381, 6408-6409`):** `char text[24]` recibe `"SWITCH TO ACCOUNT "` + `k->origin[2] & 0x7FFFFFFFu` (hasta 29 bytes) directamente desde un descriptor QR/SD no confiable (desborda 5 bytes en pila).
  4. **Desbordamiento de pila en `qrcode_initBytes()` (`SW/src/QRCode-master/src/qrcode.c:210-216, 770-808`, `SW/src/screens.c:1025-1056`):** `qrcode_initBytes()` tiene el comentario `// @TODO: Return error if data is too big.` y `bb_appendBits()` no comprueba `capacityBytes`. Si el texto excede `dataCapacity`, desborda el VLA `codewordBytes[]` en pila y la línea 800 `(dataCapacity * 8) - codewords.bitOffsetOrWidth` sufre underflow `uint32_t`. Además, `draw_qr_frame()` (`screens.c:1029`) comprueba `qrcode_initText(...) < 0` asumiendo falsamente que detecta exceso de tamaño, y `drawVersion()` (`qrcode.c:354`) usa `int8_t size` (desborda en versión ≥ 28).
  5. **Lectura OOB de 4 bytes en `psbt_keypath_has_coin()` (`SW/src/main.c:6523-6528`):** Llama a `psbt_path_element(kp, 0)` **antes** de verificar `kp->path_len >= 2`. Una derivación BIP174 válida de solo fingerprint (`val_len == 4`, `path_len == 0`) provoca una lectura de 4 bytes fuera de `val` (incluso más allá del fin del búfer PSBT).
  6. **Lectura OOB de 32 bytes por clave pública `0x04` (`SW/src/crypto/ecdsa.c:324-328`, `SW/src/psbt_sign.c:329, 502, 660`):** `ecdsa_verify()`, `taproot_output_point()` y `psbt_public_ckd()` pasan búferes de **33 bytes** a `ecdsa_read_pubkey()` sin verificar `pub[0] == 0x02 || pub[0] == 0x03`. Si el primer byte es `0x04`, `ecdsa_read_pubkey()` lee 65 bytes (32 bytes más allá del búfer).
- **Impacto:** Corrupción de pila/estructuras, denegación de servicio (excepción MIPS) o potencial ejecución arbitraria de código a partir de códigos QR o archivos SD maliciosos.
- **Remediación:**
  - Ampliar `label` a `[16]`, `plan->refuse_text` y `text` a `[32]` y usar formateo acotado (además de validar `account <= BIP84_ACCOUNT_MAX`).
  - En `qrcode_initBytes()`, validar `1 <= version <= 40`, `ecc <= 3`, verificar la longitud exacta en bits frente a `dataCapacity * 8` antes de escribir (retornando `-1` si excede), añadir comprobación de límite en `bb_appendBits()` y usar `uint8_t size` en `drawVersion()`.
  - En `psbt_keypath_has_coin()`, comprobar `if (kp->path_len < 2) return false;` antes de leer `psbt_path_element(kp, 0)`.
  - En `ecdsa_verify()`, `taproot_output_point()` y `psbt_public_ckd()`, exigir `pub[0] == 0x02 || pub[0] == 0x03` (o añadir parámetro de longitud en `ecdsa_read_pubkey()`).

---

### [IND-H6] Desbordamientos Enteros en `descriptor.c` (`read_uint`, `cbor_skip`) y Lectura OOB de Pila No Inicializada en `read_cbor_int()`
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/descriptor.c:52-62, 384-401`, `SW/src/main.c:4937-4948, 7656, 7697-7721`
- **Análisis técnico:**
  1. **`descriptor.c:56` (`read_uint`):** `n = n * 10u + digit; if (n >= HARDENED) return false;` — para `"4294967297"` (`2^32 + 1`), tras 9 dígitos `n = 429496729 < HARDENED`; al multiplicar por 10 y sumar 7 desborda `uint32_t` a `1 < HARDENED`, devolviendo `true` con `*v = 1`. Afecta al umbral `m`, `Policy: m of n` e índices de derivación.
  2. **`descriptor.c:395` (`cbor_skip`):** `uint32_t more = (major == CBOR_MAP) ? 2 * arg : ...`. Con `arg = 0x80000000u` (5 bytes), `2 * arg` desborda `uint32_t` a `0`, pasando `more <= rem` y retornando `true` sin saltar el contenido del mapa (desincronizando el parser CBOR). Tampoco verifica `pending <= rem - more`.
  3. **`main.c:4937-4948, 7697-7721` (`read_cbor_int` y cabecera de bytestring en `scan_ur_message`):** `decoded_bytes[512]` no se inicializa y se leen 5 campos consecutivos sin verificar `cursor < decoded_len` ni el tipo mayor CBOR. Un UR con CRC-32 válido y cuerpo corto (p. ej. `[0x85]`) lee hasta ~23 bytes de pila no inicializada, desplaza `buf[*idx] << 24` con signo (UB si `>= 0x80`), y acepta `cbor_seq == 0` o `cbor_msg_len == 0`.
- **Impacto:** Interpretación divergente de umbrales/rutas de descriptores respecto a otros monederos, desincronización de CBOR y uso de datos residuales de pila como cabeceras UR.
- **Remediación:**
  - En `read_uint()`: comprobar `if (n > (HARDENED - 1u - d) / 10u) return false;` antes de multiplicar.
  - En `cbor_skip()`: rechazar `major == CBOR_MAP && arg > rem / 2` y comprobar `more > rem || pending > rem - more`.
  - Sustituir `read_cbor_int()` por `bool read_cbor_uint(const uint8_t *buf, uint32_t len, uint32_t *idx, uint32_t *out)` con comprobación estricta de `major == 0`, `v <= 26`, límites en `len`, cast `(uint32_t)` antes de desplazar, validación de `str_type` y `cursor + frag_len == decoded_len` con `cbor_seq >= 1 && cbor_msg_len > 0`.

---

### [IND-H7] Vulnerabilidades de Verificación de Comisiones en PSBT (SegWit v0 CVE-2020-14199 y Bypass en Legacy)
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/psbt.c:481-502`, `SW/src/main.c:6644-6707, 7192-7206, 7238`
- **Análisis técnico:**
  1. **SegWit v0 con solo `WITNESS_UTXO`:** `psbt_plan_signing()` permite firmar inputs SegWit v0 (`P2WPKH`, `P2SH-P2WPKH`, `P2WSH`, `P2SH-P2WSH`) sin `NON_WITNESS_UTXO` mostrando únicamente una advertencia clicable (`psbt_prev_tx_warning()`). En BIP143 cada firma solo compromete el importe de *su propio* input: un coordinador malicioso puede presentar la misma transacción multi-input dos veces con importes `WITNESS_UTXO` falsificados (mostrando comisiones normales en ambas rondas) y combinar las firmas parciales en una transacción válida con comisión desorbitada (CVE-2020-14199).
  2. **Bypass del bloqueo `"LEGACY NEEDS PREV TX"` (`main.c:6651-6705`):** En la cadena `if / else if`, la comprobación `else if (single_legacy() && !amount_verified)` solo se alcanza para *nuestros* inputs aún sin firmar. Cualquier input ajeno (`plan->foreign++`) o ya firmado (`plan->already_signed++`) sale antes del `if/else if`, sorteando el rechazo duro en modo Legacy (cuyo sighash no compromete el importe de ningún input) y degradándolo a una advertencia clicable.
- **Impacto:** Robo de fondos en forma de comisión minera inflada en transacciones multi-input SegWit v0 o Legacy con inputs mixtos/ya firmados.
- **Remediación:**
  - En modo `single_legacy()`, rechazar incondicionalmente si `plan->amounts_unverified` es `true` en **cualquier** input de la transacción.
  - Para SegWit v0, exigir `NON_WITNESS_UTXO` verificado con `psbt_prev_tx_matches()` al menos siempre que `psbt->input_count > 1` (o por defecto en todo SegWit v0, permitiendo opcionalmente omitirlo solo mediante ajuste explícito de usuario).

---

### [IND-H8] Interfaz Shamir Split Permite `SSS_K > SSS_N` (Pérdida Irreversible) y Shares Sin Metadatos Autenticados
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/main.c:13102-13135` (`SEL_KN`), `SW/src/main.c:13700`, `SW/src/main.c:4121-4141` (`sss_split_kofm`)
- **Análisis técnico:**
  En `SEL_KN`, `SSS_K` puede subir hasta `cK_MAX` (6) independientemente de `SSS_N`, y `SSS_N` puede bajar hasta `3` independientemente de `SSS_K` (p. ej., `K = 6, N = 3`). `sss_split_kofm()` no verifica `k <= m`, y la vista `SHOW_SEED` (`main.c:13700`) limita la navegación a `selected_share_id < SSS_N`: el usuario solo puede copiar `N < K` shares y nunca puede reconstruir la semilla. Tampoco se reinicia `selected_share_id = 1` antes de un nuevo split. Además, al codificarse como mnemónicos BIP39 puros sin metadatos autenticados (a diferencia de SLIP-39), un error de ID de share o umbral `K` en la recuperación produce silenciosamente otra semilla distinta sin aviso de error.
- **Impacto:** Pérdida permanente e irrecuperable de fondos al dividir una semilla con `K > N` o al equivocar el número de share/umbral al reconstruir.
- **Remediación:**
  - En `SEL_KN`, acoplar los límites (`if (SSS_K > SSS_N) SSS_N = SSS_K;` al subir `K`, y `if (SSS_N < SSS_K) SSS_K = SSS_N;` al bajar `N`), añadir `if (k > m) return false;` en `sss_split_kofm()`, y reiniciar `selected_share_id = 1` al comenzar cada split.
  - Mostrar el *master fingerprint* de 4 bytes de la semilla original al finalizar Split y al finalizar Merge para que el usuario verifique que la reconstrucción coincide.

---

### [IND-H9] Fugas de Canal Lateral en GHASH (AES-GCM), ECC (`ecdsa.c`), Inversión Modular (`bignum.c`) y BIP340
- **Severidad:** Alta
- **Ubicaciones:**
  - `SW/src/crypto/aes/gf128mul.h:153-156`, `SW/src/crypto/aes/gf128mul.c:54-88`, `SW/src/crypto/aes/aesgcm.c:159`
  - `SW/src/crypto/ecdsa.c:114, 252, 272`
  - `SW/src/crypto/bignum.c:1127-1231`, `SW/src/crypto/options.h:49`, `SW/src/psbt_sign.c:302, 616`
- **Análisis técnico:**
  1. **GHASH con ramas sobre la clave secreta `H`:** Con `NO_TABLES` activo, `gf_mul(a, ctx->ghash_h)` recorre los 16 bytes de la subclave secreta `H = AES_K(0)` con 8 ramas `if (ch & X_k) xor_block_aligned(a, a, p[k]);` por byte (y tablas `gf_tab[256]`), filtrando por tiempo/potencia cada bit de `H`. Además `p[8]` (128 B) no se borra al retornar.
  2. **ECC sin contramedidas de canal lateral:** `curve_to_jacobian()` fija `z = 1` (sin *Z-blinding* proyectivo); `point_multiply()` indexa directamente `pmult[bits >> 1]` con ventanas secretas del escalar en vez de usar `point_select()` en tiempo constante.
  3. **Inversión modular sobre el nonce ECDSA `k`:** Con `USE_INVERSE_FAST 1`, `bn_inverse_fast()` selecciona direcciones de pila dependientes de secretos mediante `BN_INVERSE_FAST_TERNARY` en 522 iteraciones y realiza divisiones enteras `k / 29` y `k % 29` (instrucción `DIV` de tiempo variable en MIPS32) con el contador secreto `k`.
  4. **BIP340 sin entropía auxiliar:** `psbt_taproot_sign()` pasa `zero_aux[32]` todo-ceros; combinado con `z = 1`, facilita trazas repetibles DPA/EM.
- **Impacto:** En un modelo de amenaza físico con análisis de potencia/EM (pertinente para un firmante hardware sin Elemento Seguro), filtrar pocos bits del nonce ECDSA `k` en varias firmas permite recuperar la clave privada completa mediante ataques de retículos (*lattice attacks*); filtrar `H` compromete la autenticidad de AES-GCM.
- **Remediación:**
  - Reemplazar las ramas en `gf_mul()` por enmascaramiento branchless en tiempo constante (o multiplicador GF($2^{128}$) carryless constante) y ejecutar `memzero(p, sizeof(p))`.
  - Restaurar `point_select()` (escaneo completo con `bn_cmov`) en `ecdsa.c:252, 272` y añadir *Z-blinding* proyectivo aleatorio en `curve_to_jacobian()`.
  - Proteger `bn_inverse(&k, &curve->order)` en `psbt_sign.c:302` mediante cegado multiplicativo (`(k * b)^-1 * b mod n`) o desactivar `USE_INVERSE_FAST` (inversión por Fermat constante).
  - Mezclar entropía fresca en `aux` de BIP340 cuando no se requieran vectores deterministas.

---

### [IND-H10] Exposición de Texto Plano en Fallo AES-GCM, Ausencia de Límites `tag_len` y Borrado Incompleto de Secretos en Primitivas Criptográficas
- **Severidad:** Alta
- **Ubicaciones:**
  - `SW/src/crypto/aes/aesgcm.c:356, 447-448, 456, 499-518`
  - `SW/src/vault.c:121-137, 225-239`
  - `SW/src/sha256.c:46-83, 114-158`, `SW/src/sha512.c:94-140, 222-293`
  - `SW/src/crypto/aes/aeskey.c:182, 479`, `SW/src/crypto/aes/aescrypt.c:98, 233`
  - `SW/src/psbt_sign.c:47-66, 355, 480-492, 557-591, 601, 608, 623, 638-644`
  - `SW/src/crypto/ecdsa.c:53, 83, 130, 179, 235, 347`, `SW/src/main.c:4052` (`eval_poly_block`)
- **Análisis técnico:**
  1. **AES-GCM (`aesgcm.c:447-448, 499-518`):** `gcm_decrypt_message()` descifra `msg` in-place antes de validar el tag y **no borra `msg` ni `local_tag[16]`** si la verificación falla (incumpliendo NIST SP 800-38D §7.2; `vault_record_open()` tampoco limpia el sector al fallar). Tampoco valida `tag_len == 0` (aceptaría cualquier falsificación con `consteq(..., 0) == true`) ni `tag_len > 16` (desbordamiento de pila de `local_tag[16]`). Además `gcm_end()` (`line 456`) usa `memset()` en lugar de `memzero()`.
  2. **Secretos de firma en `psbt_sign.c`:** `hmac_sha256()` y `tagged_scalar()` **nunca borran `SHA256_CTX ctx`** — dejando `priv_key`, `K` (RFC 6979) y `t = d ^ H_aux(0)` (con `H_aux(0)` constante pública, recuperando directamente la clave privada Taproot `d`!) en `ctx.data[64]` en la pila. Además, `psbt_taproot_sign()` y `psbt_bip340_sign()` escriben `sig[64]` antes de `bip340_verify_point()` y **no borran `sig` si la verificación falla** (riesgo de fuga ante inyección de fallos).
  3. **Primitivas hash/AES/Shamir:** `sha256_transform()` (`m[64]`), `sha512.c:TransformFunction()` (`W[16]`), `aeskey.c` (`ss[8]`), `aescrypt.c` (`b0/b1`), `gcm_compute_tag()` (`tbuf`), `ecdsa.c` (temporales jacobianos) y `main.c:4052` (`eval_poly_block`: `X, Y, T, Ck` con `c0` y los coeficientes de Shamir) nunca invocan `memzero()`.
- **Impacto:** Material de claves privadas, nonces y texto plano sin autenticar persisten en la pila durante toda la sesión (y tras fallos/excepciones); futuros llamadores de `aesgcm` con `tag_len` no fijo quedan expuestos a bypass de autenticación o desbordamiento de pila.
- **Remediación:**
  - En `gcm_compute_tag()` y `gcm_decrypt_message()`, exigir `1 <= tag_len <= BLOCK_SIZE`; en fallo de autenticación, ejecutar `memzero(msg, msg_len)`; borrar siempre `local_tag` y `tbuf`; usar `memzero` en `gcm_end()`.
  - Añadir `memzero()` en `vault_record_open()` en caso de error, y al final de `sha256_transform`, `sha256_final`, `sha512.c`, `aeskey.c`, `aescrypt.c`, `hmac_sha256`, `tagged_scalar`, `bip340_sign_even`, `eval_poly_block` y rutinas jacobianas de `ecdsa.c`.
  - En `psbt_taproot_sign()` y `psbt_bip340_sign()`, borrar `sig` si `bip340_verify_point()` falla (o usar búfer temporal y copiar solo tras verificar).

---

### [IND-H11] Persistencia de Semillas SD en `buffer[512]` y de Claves Privadas Previas en `DERIVE_WORDS` / Cambio de Passphrase
- **Severidad:** Alta
- **Ubicaciones:**
  - `SW/src/screens.c:1463-1497` (`print_SD_preview()`)
  - `SW/src/main.c:3999-4031` (`load_and_verify_sd_slot()`)
  - `SW/src/main.c:14240-14250` (`DERIVE_WORDS`)
  - `SW/src/main.c:14422-14440, 14498-14507, 2147-2151` (cambio de passphrase / script)
- **Análisis técnico:**
  1. `print_SD_preview()` lee hasta 8 sectores de semillas SD en el búfer global `buffer[512]` y retorna sin `memzero(buffer, sizeof(buffer))`. Lo mismo ocurre en la rama no-KEF de `load_and_verify_sd_slot()`, dejando la entropía XOReada y su byte clave `buffer[cSD_XOR_ADDR]` intactos en SRAM (y en semillas de 12 palabras llena `data_array_256b[16..31]` con `XOR_SD`).
  2. Al cargar una semilla hija BIP85 en `DERIVE_WORDS`, se sobrescribe `data_array_256b`, pero **no se borran** las claves privadas de la semilla padre (`wallet_root`, `bip84_*_node*`, `ms_*_node*`, `vault_key`, `ms_wallet`, `bip84_cached_xpub/zpub`).
  3. Al cambiar de passphrase en modo single-sig, las claves multisig derivadas de la passphrase anterior (`ms_*_node*`, `ms_wallet`) permanecen en SRAM.
- **Impacto:** Simplemente listar slots SD (incluso pulsando BACK) deja la semilla en claro en SRAM; trabajar con una semilla hija BIP85 o una nueva passphrase conserva las claves maestras del padre o de la passphrase anterior en memoria.
- **Remediación:** Invocar `memzero(buffer, sizeof(buffer))` al salir de `print_SD_preview()` y en todos los retornos de `load_and_verify_sd_slot()`; extraer una función `wallet_keys_wipe()` e invocarla en `DERIVE_WORDS`, en cada cambio de passphrase y dentro de `secrets_wipe()`.

---

### [IND-H12] Cabecera del Vault Sin Autenticación (Wraparound de `write_counter`, Sobrescritura Cross-Vault, Rollback y Empalme de Registros)
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/vault.c:38-60, 63-69, 104-137, 303-335`, `SW/src/main.c:9659-9691, 9763-9773`
- **Análisis técnico:**
  La cabecera del Vault (sector 501: `vault_id`, `write_counter`, bitmap de 194 bytes) solo está protegida por un **CRC-32 no criptográfico** (`header_crc()`).
  1. **Wraparound de `write_counter` (`vault.c:316-318`):** `vault_reserve()` calcula `session.counter + 1` y `session.counter + parts` sin verificar desbordamiento de `uint64_t`. Fijando `write_counter = 0xFFFFFFFFFFFFFFFF` (con CRC-32 recalculado), la siguiente reserva envuelve el contador a `0` y lo persiste, rompiendo permanentemente `vault_write_record()` (`VAULT_ERR_CLOSED`).
  2. **Sobrescritura cross-vault y ocultación:** Modificando el bitmap en sector 501, un atacante con acceso a la SD puede provocar que `vault_reserve()` asigne y sobrescriba sectores ocupados por registros de otra passphrase en la misma tarjeta, u ocultar entradas de `vault_scan()`.
  3. **Rollback y trasplante entre tarjetas:** La AAD de cada registro (`vault.c:63-69`) solo cubre `'V','R',version,part,sector_no[4]` y **no incluye `vault_id`** ni época. Un registro antiguo (borrado o editado) puede reinyectarse en su sector o trasplantarse a otra tarjeta SD cifrada con la misma semilla.
  4. **Empalme de Parte 2 en descriptores divididos (`main.c:9659-9691`):** Parte 1 cifra el número de sector `next` de Parte 2, pero no vincula criptográficamente el contenido/nonce de Parte 2; una Parte 2 antigua capturada en el sector `next` puede sustituirse por la actual.
- **Impacto:** Denegación de servicio persistente sobre el Vault, pérdida de entradas de otras bóvedas en la misma SD y ataques de rollback/sustitución de entradas guardadas (incluidos descriptores multisig o notas).
- **Remediación:**
  - En `vault_reserve()`, añadir `if (session.counter > UINT64_MAX - parts) return VAULT_ERR_FULL;`.
  - En descriptores de 2 partes, incluir en Parte 1 el SHA-256 (o los 16 primeros bytes) de Parte 2 y verificarlo en `vault_load_descriptor()`.
  - En un formato v2 del Vault, incluir `vault_id` en la AAD de cada registro y evaluar claves separadas para cifrado y derivación SIV (aprovechando los 64 bytes ya devueltos por `bip85_entropy()` en `vault_derive_key()`).

---

### [IND-H13] Debilidades Criptográficas de KEF (10.000 Iteraciones por Defecto, Tag GCM de 32 Bits sin AAD, CTR v15 Maleable)
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/kef.h:26-30`, `SW/src/kef.c:99-101, 204-206, 254-275`, `SW/src/main.c:938, 11292-11293`
- **Análisis técnico:**
  1. **Coste offline bajo por defecto:** `kef_steps` por defecto es `1` (**10.000 iteraciones** de PBKDF2-HMAC-SHA256, algoritmo no *memory-hard*). En una GPU moderna de consumo (~1M intentos/s a 10k iteraciones), cualquier contraseña humana corta o PIN es crackeable offline en segundos/minutos si se captura el QR o la tarjeta SD, y `kef_export_run()` no muestra advertencia específica al exportar con 10.000 iteraciones.
  2. **Tag de 32 bits sin AAD (KEF v20):** Por compatibilidad con Krux v26.09.0, `KEF_TAG_LEN = 4` (tasa de falsificación $2^{-32}$, desaconsejada por NIST SP 800-38D Apéndice C) y `hdr = NULL, hdr_len = 0` (metadatos del sobre fuera de AAD).
  3. **KEF v15 (importación):** Usa AES-CTR con `SHA-256(P)[:4]` cifrado (sin clave), vulnerable a maleabilidad si el atacante conoce el texto plano.
- **Impacto:** Compromiso offline de semillas exportadas en KEF cuando se combinan con contraseñas de baja entropía y el valor por defecto de 10.000 iteraciones.
- **Remediación:** Elevar el valor por defecto de `kef_steps` (p. ej., a `10` = 100.000 iteraciones, totalmente compatible con Krux) o mostrar advertencia roja/amarilla explícita cuando `iterations < 100,000` recomendando contraseñas EFF de alta entropía; documentar explícitamente las limitaciones de los formatos Krux v20/v15.

---

### [IND-H14] Condición de Carrera TOCTOU por Cambio de Tarjeta SD en `sd_save_file()` y `vault_create()`
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/main.c:7067-7116` (`sd_save_file()`), `SW/src/main.c:9462-9518` (`vault_create()`)
- **Análisis técnico:**
  `sd_save_file()` comprueba `cSD_MARKER_SECTOR` para rechazar tarjetas de semillas (`line 7080`), monta FatFs (`line 7086`), determina el nombre de archivo libre y **bloquea en `psbt_wait_key()` (`line 7108`)** esperando confirmación (`"WRITE IT TO THE CARD?"`). Al pulsar `OK`, escribe directamente con `sd_files_save()` usando el objeto `FATFS` cacheado **sin re-inicializar la tarjeta ni re-comprobar `cSD_MARKER_SECTOR`**. De forma análoga, `vault_create()` espera confirmación de usuario y escribe el sector 501 sin re-verificar el marcador ni que el sector 501 siga vacío.
- **Impacto:** Si el usuario intercambia la tarjeta de archivos por su tarjeta Seed/Vault durante la pantalla de confirmación, FatFs escribe datos directamente en sectores crudos según la geometría FAT de la tarjeta anterior, destruyendo ranuras de semillas o registros del Vault.
- **Remediación:** Justo tras recibir `OK_BT` en `sd_save_file()`, volver a ejecutar `sd_init()`, verificar que `cSD_MARKER_SECTOR` no sea una tarjeta Seedmate, desmontar/remontar FatFs y re-verificar que el archivo no existe antes de escribir. En `vault_create()`, re-verificar marcador y sector 501 en blanco tras `OK_BT`.

---

### [IND-H15] Bootloader: Solapamiento de IVT Multi-Vector con `.boot_ui_data` y Orden Inseguro de Borrado / Commit en Flash
- **Severidad:** Alta
- **Ubicaciones:**
  - `bootloader/src/config/default/p32MM0256GPM036.ld:17, 48, 158-163` y `bootloader.production.map:2352-2392`
  - `bootloader/src/config/default/initialization.c:170-173`, `bootloader/src/hex_flash.c:133-144, 199-201, 214`
  - `bootloader/src/main.c:397-398, 412-418`, `bootloader/src/boot_ui.c:82-84, 139-141, 151-153`
- **Análisis técnico:**
  1. **IVT solapada por `.rodata` con interrupciones habilitadas:** Con `_ebase_address = 0xBFC01000` e `INTCON.MVEC = 1` (`EVIC_Initialize()`), los vectores de interrupción residen en `0xBFC01200..0xBFC01528`. El script de enlace ubica `boot_ui_data_mem` en `0x9FC01190..0x9FC016FF` (cadenas de UI y fuentes `Font`/`Font2`), mientras `SYS_Initialize()` y `nvm_execute()` habilitan interrupciones globales (`__builtin_enable_interrupts()`). Actualmente solo queda enmascarado porque no hay `IECx` activos, pero cualquier interrupción (p. ej. fallo de reloj FSCM o cambio futuro) saltaría a ejecutar bitmaps de fuentes como instrucciones.
  2. **Salto a aplicación medio borrada o corrupta:** `hexflash_begin()` borra primero la página `0x1D003000` (IVT de la app) **antes** que `0x1D003800` (vector de reset). Si falla el borrado de `0x1D003000` (o de `BOOT_STATE_PHYS` en `main.c:397`), o si `hexflash_commit()` falla tras grabar `word0` de `0x1D003800`, `app_missing()` (que además lee KSEG0 `0x9D003800` en lugar de KSEG1 no cacheado `0xBD003800`, y en `main.c:416` sin `volatile`) devuelve `false`, provocando que `fail_app_erased()` → `finish()` muestre `"APP ERASED: OK RETRIES"` y acto seguido llame a **`JumpToApp()`** sobre una aplicación corrupta.
- **Impacto:** Ejecución de datos como código en el bootloader ante cualquier interrupción inesperada; ejecución de una app parcialmente borrada ante un fallo de escritura/borrado Flash o corte de energía.
- **Remediación:**
  - Eliminar `EVIC_Initialize()` y `__builtin_enable_interrupts()` del bootloader (es 100% polling), y guardar/restaurar `Status.IE` en `nvm_execute()`.
  - En `hexflash_begin()`, borrar primero `HEXFLASH_APP_PHYS_RESET` (`0x1D003800`) antes que el resto de páginas.
  - Hacer que `fail_app_erased()` llame incondicionalmente a `software_reset()` (nunca a `JumpToApp()`).
  - Leer `0xBD003800` vía `const volatile uint32_t *` y comprobar tanto `word0` como `word1`.

---

### [IND-H16] `lms_sign.html` No Bloquea Firmas con Índices No Pre-Registrados (Riesgo Catastrófico de Reutilización OTS)
- **Severidad:** Alta
- **Ubicaciones:** `SW/signatures/lms_sign.html:425-429, 449-460, 585-587, 740-744, 892-946`, `SW/signatures/SIGNATURES.md:39, 48-50`
- **Análisis técnico:**
  1. Aunque `SIGNATURES.md:39` afirma *"It refuses an index whose row here has another hash (or none)"*, `indexProblem()` (`lms_sign.html:449-460`) solo rechaza si existe una fila con otro hash; si el índice `q` **no tiene fila** en `SIGNATURES.md`, `refresh()` solo muestra un aviso amarillo sin establecer `blocked = true`, permitiendo firmar.
  2. El regex de `parseRecord()` (`line 425`: `/^\|\s*(\d{1,4})\s*\|(.*)\|$/`) descarta silenciosamente filas válidas de Markdown sin barra `|` final, con comentarios tras la barra o con más de 4 dígitos.
  3. `openFolder()` (`lines 740-744`) busca `"UPDATE.SIG"` sensible a mayúsculas (a diferencia de `takeFolderInput` en la línea 756) y solo en subcarpetas directas, ignorando `.sig` guardados en la raíz o subniveles.
- **Impacto:** En LMS (esquema *stateful* de un solo uso), firmar dos archivos distintos con el mismo índice `q` revela preimágenes suficientes de las cadenas Winternitz para que cualquiera falsifique firmas `UPDATE.SIG` arbitrarias, comprometiendo permanentemente la clave pública embebida en todos los dispositivos.
- **Remediación:** Bloquear el botón `Sign` salvo que `recordHasIndex(record, q, fileHash)` sea `true` (cumpliendo la política de pre-registro en `SIGNATURES.md`); hacer el escaneo de `openFolder()` recursivo y *case-insensitive*; emitir error explícito ante cualquier fila de tabla malformada en `parseRecord()`.

---

### [IND-H17] Colisión Vertical en `psbt_confirm_signing()` Oculta Advertencias Críticas Bajo la Rejilla de Botones
- **Severidad:** Alta
- **Ubicaciones:** `SW/src/main.c:6773-6930` (`psbt_confirm_signing()`)
- **Análisis técnico:**
  La pantalla mide `160×128` px y `grid_confirm("SIGN")` ocupa `x = 63..153, y = 105..125`. Las líneas `6880-6899` dibujan hasta 5 advertencias críticas (`AMOUNTS NOT VERIFIED`, `CHANGE NOT VERIFIED`, `HIGH CHANGE INDEX`, `BURNS BTC`, `other_mode_out`) sin comprobar `y <= CONFIRM_LAST_Y` (97). Con una dirección Bech32m/P2WSH de 62 caracteres (o 3+ destinos) + comisión alta, `y` llega a `79` antes de la primera advertencia: la 4.ª (`BURNS BTC`, `y = 106`) y la 5.ª (`TO YOUR SINGLE SIG / MULTISIG`, `y = 115`) colisionan con y quedan parcialmente o totalmente sobrescritas por `grid_confirm("SIGN")` en la línea 6923.
- **Impacto:** Un coordinador malicioso puede combinar condiciones de advertencia para empujar y ocultar visualmente alertas críticas como quema de BTC en `OP_RETURN` o desvío entre modos single-sig/multisig.
- **Remediación:** Si el número de advertencias supera el espacio disponible hasta `CONFIRM_LAST_Y`, presentar una pantalla dedicada (o paginada) de `"WARNINGS"` antes de la confirmación final `"SIGN TRANSACTION?"`.

---

### [IND-H18] Vulnerabilidades en Decodificadores de Entrada (`fountain.c`, `sampler.c`, UART2 ISR y Consumo de Pila con `tinflate`)
- **Severidad:** Alta
- **Ubicaciones:**
  - `SW/src/fountain.c:28-58, 110-164`
  - `SW/src/sampler.c:19-68, 82-96`
  - `SW/src/config/v2/peripheral/uart/plib_uart2.c:376-399`, `SW/src/main.c:7398-7406, 7564-7579, 8025-8062`
  - `SW/src/tinf/tinflate.c:37-56, 266, 560`, `SW/src/main.c:7500, 7656`
- **Análisis técnico:**
  1. **Fountain XOR con RAM residual (`fountain.c:48, 28-34`):** `fountain_init()` no limpia `pure_parts` (que comparte `fountain_ram` con KEF/Vault/PSBT/descriptores) y `fountain_process_frame()` no verifica que todas las tramas compartan el mismo `payload_len`. En `reduce_mixed_frame()`, si `mixed->payload_len > pure_lengths[pure_idx]`, se hace XOR con hasta 249 bytes de memoria residual anterior. Además, no fija ni comprueba `msg_len` ni `checksum` entre tramas, y no deduplica `mixed_frames` (8 tramas repetidas agotan `MAX_MIXED_FRAMES`).
  2. **`sampler.c` (`lines 62-67, 83-96`):** `seq == 0` provoca underflow `seq - 1 = 0xFFFFFFFFu`; falta comprobación de `total == 0 || total > MAX_UR_TOTAL_PARTS` en la API; y los bucles finales de `init_fountain_distribution()` fijan `alias_probs[idx] = 1.0` sin asignar `alias_table[idx] = idx`, por lo que cuando `rng_next_double()` redondea a `1.0` lee `alias_table[c]` sin inicializar/residual.
  3. **UART2 Error ISR (`plib_uart2.c:376-399` + `main.c:7398-7406`):** Ante un error hardware (`OERR`/`FERR`/`PERR`), `UART2_ERR_InterruptHandler` invoca `scan_rx_callback`, que nunca llama a `UART2_ErrorGet()`, inyectando un byte duplicado (`scan_rx_byte` previo) en `scan_rx_ring` y ocultando el overrun a `qr_read_raw()` (afecta a payloads sin CRC como SeedQR compacto o texto plano). Además, `qr_read_raw()` nunca llama a `SYS_Tasks()`, deja de comprobar `BT1` tras recibir el primer byte, carece de timeout total y tiene underflow si `cap == 0`; el bucle interno de `main.c:7564` omite `!idle_expired()`.
  4. **Presión crítica de pila (`tinflate.c:560`):** `tinf_uncompress()` reserva `struct tinf_data` (~1.260 B) + `lengths[320]`/`offs[32]` (~352 B) en pila; llamado desde `vault_new_descriptor` → `scan_ur_message` (`burst_buffer[850] + decoded_bytes[512]`) supera **~3,5+ KB** de pila sobre 8,2 KB libres totales en un MCU de 32 KB SRAM.
- **Impacto:** Corrupción o contaminación de tramas UR con datos de sesiones previas, DoS en escaneo, inyección silenciosa de bytes erróneos en QR no autenticados y riesgo de agotamiento de pila durante descompresión BBQr.
- **Remediación:**
  - En `fountain.c`: limpiar `fountain_ram` en `fountain_init()`, fijar/validar `expected_msg_len`, `expected_checksum` y `expected_payload_len`, rechazar `seq == 0 || msg_len == 0` y deduplicar `mixed_frames`.
  - En `sampler.c`: validar `seq >= 1 && total >= 1 && total <= MAX_UR_TOTAL_PARTS` y asignar `alias_table[idx] = idx`.
  - En `scan_rx_callback()`: comprobar `if (UART2_ErrorGet() != UART_ERROR_NONE) { scan_rx_overflow = true; UART2_Read(&scan_rx_byte, 1); return; }`. En `qr_read_raw()`: guardar `cap >= 2`, llamar a `SYS_Tasks()`, comprobar `BT1` y añadir timeout máximo global.
  - Extraer el bucle de escaneo (`burst_buffer`/`decoded_bytes`) de `scan_ur_message()` a una función `noinline` separada para liberar 1.362 B de pila antes de invocar `bbqr_finish()`/`tinf_uncompress()`.

---

## 4. Hallazgos Medios (MEDIUM)

### [IND-M1] Bloqueos `NVMBWP` / `NVMPWP` No Verificados Tras Escritura y `NVMBWP` Desbloqueado Durante Actualizaciones
- **Ubicaciones:** `bootloader/src/main.c:86-92, 110-113`
- **Análisis:** `JumpToApp()` ejecuta `nvm_protect()` sobre `NVMBWP` y `NVMPWP`, pero no lee de vuelta ambos registros para confirmar que las máscaras y los bits de bloqueo (`BWPULOCK == 0`, `PWPULOCK == 0`) fueron aceptados por el hardware (un reordenamiento de compilación o glitch que rompa la ventana de `NVMKEY` fallaría silenciosamente). Además, el bootloader nunca necesita escribir Boot Flash, por lo que `NVMBWP` podría bloquearse desde el inicio de `main()`.
- **Remediación:** Bloquear `NVMBWP` al arrancar el bootloader y verificar explícitamente por lectura los valores exactos de `NVMBWP` y `NVMPWP` en `JumpToApp()`, reiniciando/deteniendo el MCU en caso de discrepancia.

---

### [IND-M2] Validación Laxa del Parser Intel HEX y Discrepancias entre Bootloader y `lms_sign.html`
- **Ubicaciones:** `bootloader/src/main.c:200-206, 233-289, 437-451`, `bootloader/src/hex_flash.c:99-196`, `SW/signatures/lms_sign.html:404-411`
- **Análisis:**
  1. `process_hex_file()` no se detiene al hallar `END_OF_FILE_RECORD`; registros de datos posteriores sin un segundo EOF que terminen desalineados respecto a 8 bytes descartan silenciosamente hasta 7 bytes al no llamar a `flush_dw()`.
  2. `record_is_valid()` usa `bytes * 2u > hex_chars` en vez de `!=`, y `ConvertAsciiToHex()` ignora basura tras el último dígito hex; texto fuera de `:...\r\n` se ignora.
  3. `main.c:254` lee `hexRec[3]` **antes** de `record_is_valid()` (en registros cortos `< 8` dígitos lee bytes residuales del registro anterior).
  4. `hex_flash.c` no exige `rec[0] == 0` en EOF, mantiene `ext`/`has_reset` estáticos sin reinicio en fallo temprano, permite alias de dirección con `& 0x1FFFFFFFu`, y en Pasada 2 omite silenciosamente (`continue`) direcciones fuera de rango.
  5. `lms_sign.html:hexProblem()` no valida tamaño `<= 1 MB`, checksums, longitud `< 190`, rango de direcciones, vector de reset ni salto de línea final (el bootloader exige CR/LF tras `:00000001FF`, arriesgando quemar un índice LMS en un archivo no flasheable).
- **Remediación:** Exigir `digits == bytes * 2u && digits == record.len - 1u`, validar `record_is_valid()` antes de leer `hexRec[3]`, rechazar contenido tras EOF y fuera de registros, añadir `hexflash_check_init()`, fallar en direcciones fuera de rango en Pasada 2 y replicar las mismas validaciones en `lms_sign.html`.

---

### [IND-M3] Evasión de `"UNOFFICIAL FIRMWARE"` (`warn_unofficial()`) al Cancelar o Fallar una Actualización
- **Ubicaciones:** `bootloader/src/main.c:320-325, 353-387`, `bootloader/src/boot_ui.c:126-148`
- **Análisis:** Al entrar en modo actualización con firmware no oficial instalado y cancelar con `BACK` (o fallar antes de borrar, p. ej., sin SD), `fail_app_intact()` / `finish()` llama directamente a `JumpToApp()` (`boot_ui.c:141`) sin comprobar `state_official()`, saltándose la pantalla roja `"UNOFFICIAL FIRMWARE"`.
- **Remediación:** Hacer que `finish()` reinicie mediante `software_reset()` para que todo arranque de la app pase por la comprobación única de `main.c:323` (o invocar `if (!state_official()) warn_unofficial();` justo antes de saltar).

---

### [IND-M4] Traspaso Bootloader → Aplicación Incompleto
- **Ubicaciones:** `bootloader/src/main.c:94-122`, `bootloader/src/boot_ui.c:23-34`, `bootloader/.../plib_clk.c:105-119`, `SW/.../plib_clk.c:101-119`
- **Análisis:** `JumpToApp()` desactiva `SPI3CON`, pero deja `SPI1CON` activo (si `ui_init()` se ejecutó), no limpia flags `IFS0..2`/`INTCON.MVEC`, no borra la RAM del bootloader (`asciiBuffer`, `page_buf`, pila) y mantiene `SPLL` como fuente de reloj mientras la app vuelve a escribir `SPLLCON` (Microchip exige conmutar primero a `FRCDIV` antes de modificar `SPLLCON`).
- **Remediación:** Desactivar `SPI1CON`, limpiar `IEC*`/`IFS*`/`INTCON.MVEC`, volver a `FRCDIV` (o reiniciar limpiamente con `software_reset()` tras actualizar) y poner a cero la RAM usada por el bootloader antes de saltar.

---

### [IND-M5] `lms_sign.html`: Mnemónicos de 12 Palabras Reducen la Seguridad Post-Cuántica y Búferes SHA Sin Borrar
- **Ubicaciones:** `SW/signatures/lms_sign.html:142-144, 211-238, 862-883`
- **Análisis:** `bip39Entropy()` admite mnemónicos de 12 palabras (128 bits), lo que frente al algoritmo de Grover ofrece solo **64 bits de seguridad post-cuántica** (debilitando la garantía de 128 bits de `LMS_SHA256_M32_H10`). Además, los arrays globales `SHA_W` (256 B), `SHA_S` (32 B) y `SHA_BLOCK` (64 B) nunca se ponen a cero tras derivar `SEED` y las hojas `x_q[i]`.
- **Remediación:** Exigir 24 palabras (256 bits) para claves de firma de firmware (o mostrar advertencia bloqueante para 12 palabras) y ejecutar `SHA_W.fill(0); SHA_S.fill(0); SHA_BLOCK.fill(0);` en el bloque `finally` de `withKey()`.

---

### [IND-M6] Watchdog Desactivado (`FWDTEN = OFF`), Bucles SPI Sin Timeout y Manejadores de Fallo/Excepción Sin Borrado de Secretos
- **Ubicaciones:** `bootloader/.../initialization.c:79`, `SW/.../initialization.c:79`, `exceptions.c:116-155`, `SW/src/main.c:4242-4249, 11126-11133`, `SW/src/crypto/fault_handler_noop.c`, `bootloader/src/diskio.c:22,29`, `SW/src/SPI.c:20`
- **Análisis:**
  - `FWDTEN = OFF` deshabilita el watchdog hardware en ambos proyectos (pese a los comentarios en `SYS_Tasks()`).
  - `_general_exception_handler`, `_bootstrap_exception_handler`, `tc_fault_handler()` y `stack_check()` entran en bucle infinito sin borrar los secretos cargados en SRAM ni desactivar interrupciones (y en excepciones sin limpiar la pantalla).
  - `fault_handler_noop.c` sigue en `SW/src/crypto/` (excluido en `configurations.xml`, pero riesgoso para cualquier script de build futuro).
  - `stack_check()` solo comprueba un canario de 4 bytes y no se ejecuta durante marcos profundos; `spi_send()`/`spi_recv()` no tienen timeout.
- **Remediación:** Limpiar los secretos estáticos con un bucle inline sin uso de pila (y desactivar interrupciones) en `tc_fault_handler()`, `stack_check()` y los manejadores de excepción; ampliar el canario a 16–32 bytes; activar el WDT en producción; añadir timeouts a SPI y mover `fault_handler_noop.c` exclusivamente a `SW/test/`.

---

### [IND-M7] Errores de Petit FatFs (`pff.c`) y `diskio.c` en el Bootloader Frente a Tarjetas SD Maliciosas
- **Ubicaciones:** `bootloader/src/diskio.c:90-204`, `bootloader/src/diskio.h:35`, `bootloader/src/pff.c:829, 853-882`
- **Análisis:**
  1. `disk_initialize()` retorna `5`, `6`, `7` u `8` en error, pero `pff.c:829` evalúa `disk_initialize() & STA_NOINIT` (`0x01`): los errores pares `6` y `8` tienen bit 0 a cero y `pf_mount()` los interpreta como éxito.
  2. `pf_mount()` no valida `BPB_BytsPerSec == 512`, `BPB_NumFATs >= 1`, ni protege `fsize *= NumFATs` y `(tsect - rsvd - fsize - n_rootdir/16)` contra desbordamiento/subdesbordamiento de 32 bits.
  3. `disk_readp()` no comprueba `offset + count <= 512` (bajo riesgo actual pero underflow a $4 \times 10^9$ iteraciones si se viola), ni `sector < 0x800000` en SDSC, ni valida la respuesta `0x01AA` de `CMD8`.
- **Remediación:** Asegurar que todo código de error de `disk_initialize()` active el bit `STA_NOINIT`, añadir validaciones de BPB sin overflow en `pf_mount()` y añadir guardas de rango en `disk_readp()`.

---

### [IND-M8] Brechas WYSIWYS en Revisión PSBT y Cortocircuito por Fingerprint de 4 Bytes
- **Ubicaciones:** `SW/src/main.c:4964-4977, 5258-5289, 5305-5316, 5466-5472, 5928-6002, 6744-6750, 9744`
- **Análisis:**
  1. `LOCKTIME` y `RBF` solo aparecen en la última página opcional de detalles: pulsando `OK` para avanzar entre destinos y firmar (especialmente en auto-transferencias `dests == 0`) el usuario nunca ve un `locktime` lejano que congele sus fondos.
  2. Los datos de `OP_RETURN` y el contenido de scripts no estándar nunca se muestran (`"OP_RETURN DATA"` / `"NON-STANDARD SCRIPT"`), y con `dests >= 2` la confirmación no avisa de salidas no estándar.
  3. Salidas hacia `chain == 0` (recepción) o con índice de cambio muy elevado (hasta `max_index + 100` sin aviso, y hasta $2^{31}-1$ omitidas del recorrido obligatorio de `psbt_next_destination()` con solo un aviso amarillo) quedan ocultas como cambio, arriesgando fondos en índices fuera del *gap limit* estándar (20).
  4. `psbt_check_owner()` se detiene en la **primera** entrada `BIP32_DERIVATION` cuyo fingerprint de 4 bytes coincide con el nuestro; una entrada señuelo previa con nuestro fingerprint (fácil de colisionar/inyectar) provoca `PSBT_OWNER_MISMATCH`/`FP_ONLY` y bloquea la firma o enmascara nuestra propiedad.
- **Remediación:** Mostrar `LOCKTIME` (cuando `!= 0`) y alerta de script no estándar en `psbt_confirm_signing()`, previsualizar hex/longitud de `OP_RETURN`/scripts desconocidos en `psbt_view_output()`, bajar el umbral de lookahead a 20 forzando revisión explícita por encima (o en `chain == 0`), y continuar recorriendo derivaciones en `psbt_check_owner()` si el primer fingerprint no deriva la clave real.

---

### [IND-M9] Inconsistencias en los Parsers de PSBT (`psbt.c`) y Descriptores (`descriptor.c`)
- **Ubicaciones:** `SW/src/psbt.c:168-216, 408-411, 456-502, 765-788`, `SW/src/descriptor.c:92, 106-141, 203, 281, 296-305, 425-539, 593, 617-795`, `SW/src/main.c:5192-5196, 5412-5450`
- **Análisis:**
  - **En `psbt.c` / `main.c`:**
    - `psbt_add_input_field()` no respeta `PSBT_MAP_MAX_ENTRIES` (64): al firmar un input con 64 entradas añade la 65.ª y el siguiente `psbt_parse()` falla a mitad de firma; además `key_data_len + 1` y `psbt->len + add` pueden desbordar `uint32_t`.
    - `psbt_parse()` no verifica `r.pos == len` (acepta bytes basura al final) y `field_ok()` no exige `val_len == 4` para `PSBT_IN_SIGHASH_TYPE` (longitudes inválidas se ignoran silenciosamente como `SIGHASH_ALL`).
    - Si `NON_WITNESS_UTXO` tiene `prev_vout` fuera de rango y existe `WITNESS_UTXO`, `psbt_get_input()` hace fallback a `WITNESS_UTXO` en vez de rechazar; si ambos existen no comprueba igualdad.
    - `tap_merkle_root`, `tap_internal_key` y `redeem_script` se parsean pero no se validan (un `tap_merkle_root` no vacío debería rechazarse en modo BIP86-only; `redeem_script` debería validarse contra P2SH).
    - `ms_wallet_active()` no verifica `bip84_multisig_mode`, pudiendo causar falsos rechazos `"INPUT NOT IN WALLET"` al firmar single-sig con una wallet multisig previamente cargada.
    - `psbt_view_multisig()` muestra fingerprints de `BIP32_DERIVATION` sin comprobar que sus pubkeys estén realmente en el `witness_script`.
  - **En `descriptor.c`:**
    - `parse_desc_key()` descarta si cada clave especificaba `/0/*`, `/1/*` o `/<0;1>/*` y `cbor_hdkey()` ignora la clave CBOR 7 (`children`), reescribiendo todo como `/<0;1>/*`.
    - Acepta `origin_len > 4` al parsear y empaquetar (`desc_pack()`), pero `desc_unpack()` lo rechaza al recargar del Vault.
    - `b58check_decode_xkey()` acepta ceros/unos iniciales arbitrarios (`"111xpub..."`); `read_xpub()` no verifica coherencia `Ypub`/`Upub` ↔ `nested`; `parse_coldcard()` con líneas `Format:` duplicadas deja `nested = true`; `cbor_origin()` trata cualquier `CBOR_SIMPLE != FALSE` como `hardened = true`; mapas CBOR duplicados sobrescriben silenciosamente; `desc_unpack()` omite la comprobación de claves duplicadas; `desc_witness_script()` y `desc_format()` omiten guardas de `n <= DESC_MAX_KEYS`; y `eol + 1` incurre en UB de puntero más allá de `end` sin salto de línea final.
- **Remediación:** Aplicar validación estricta de longitudes, consistencia de campos BIP174/BIP371/BIP380, comprobación de duplicados en `desc_unpack()` y límites en APIs de librería, rechazar `origin_len > DESC_ORIGIN_MAX` en el parseo, y añadir `bip84_multisig_mode` a `ms_wallet_active()`.

---

### [IND-M10] Defectos de Borde en Primitivas Criptográficas (`bip85.c`, `aesgcm.c`, `kdf.c`, `shamir.c`)
- **Ubicaciones:** `SW/src/bip85.c:20-126`, `SW/src/crypto/aes/aesgcm.c:95-96, 189, 202, 416-440`, `SW/src/kdf.c:88-154`, `SW/src/kef.c:114-166`, `SW/src/SSS/shamir.c:263-316`, `SW/src/main.c:714, 4039, 11604`
- **Análisis:**
  1. **`bip85.c:add_256_mod_n`:** Si `a + b == n`, `over` queda `false` y devuelve **`n` en lugar de `0`** (y tiene comparación con salida temprana variable en tiempo). `bip85_entropy()` tampoco valida bit hardened, `I_L < n` ni `k != 0`; `process_bip85_derivation()` omite `hdnode_validate_private_key`; `bip85_password()` no valida `format` ni `index < 2^31`.
  2. **`aesgcm.c:430-438`:** Como `BRG_UI64` no está definido, se compila la rama `#else`, donde `i == 4` y `i == 12` están **invertidos** (intercambia los bits altos de `len(A)` y `len(C)` para mensajes ≥ 512 MiB). En IV ≠ 12 B (`line 189`), `xor_block_aligned()` fuerza acceso de 32 bits no alineado (excepción AdEL en MIPS32). Contadores de 32 bits sin guarda de wrap.
  3. **`PBKDF2_HMAC_SHA512` (`kdf.c`) y `kef_derive_key` (`kef.c`):** Con `iterations == 0` ejecutan silenciosamente 1 iteración; `(dkLen + 63) / 64` en `kdf.c:101` puede desbordar.
  4. **`shamir.c:263-316`:** Reserva VLAs en pila `xs[share_count][8]` y `ys[share_count][8]` **antes** de comprobar `len > SHAMIR_MAX_LEN`, no comprueba `share_count == 0` (UB) ni límite máximo, y ramifica sobre `share_indices[i] != result_index`. Además `main.c:4039` define `POLY_DEGREE_MAX 6` frente a `coeffs[5]` (`cK_MAX - 1 = 5`), y `sss_split_polyN` no rechaza `x == 0` (devolvería el secreto en claro).
- **Remediación:** Corregir la comparación `>= n` (y hacerla constante o reutilizar `bignum256`) y validaciones en `bip85.c`; definir `BRG_UI64` o corregir `i == 12`/`i == 4` y `xor_block` en `aesgcm.c`; rechazar `iterations == 0` en PBKDF2; eliminar VLAs en `shamir.c` con límites fijos y alinear `POLY_DEGREE_MAX` a `5` validando `x != 0`.

---

### [IND-M11] Búferes Secretos Adicionales Sin Zeroización en Aplicación y Pantallas
- **Ubicaciones:** `SW/src/screens.c:626, 1242, 1321, 1367`, `SW/src/QRCode-master/src/qrcode.c:706, 790`, `SW/src/main.c:511-512, 716, 2243-2255, 2898, 3607-3629, 4679, 8025-8062, 9135, 11072-11097, 11330-11422, 13332-13346, 14011, 14042-14075, 14241`
- **Análisis:**
  - `seed_qr_make()` (`text[98]`), `draw_seed_qr_view()` (`modules[]`), `draw_text_qr_view()` (`modules[466]` con contraseñas de Vault, BIP85 y `nsec`) y los VLAs internos de `qrcode.c` nunca se borran con `memzero()`.
  - `scan_rx_ring[512]` retiene el último QR escaneado (SeedQR, passphrase, KEF) hasta `session_wipe()`.
  - `append_checksum()` (`checksum_buffer[33]`) no limpia bytes `17..32` al pasar de 24 a 12 palabras ni borra `hash`/`ctx`.
  - `session_wipe()` borra `fountain_scratch_buffer()` (8.750 B) en vez de `fountain_large_buffer()` (11.934 B), dejando intacto `fountain_ram.mixed`; tampoco borra `card_history_start_bits`/`card_history_bit_len`.
  - `load_wallet_keys()` no borra `vault_key` al invalidar la caché antes de una derivación cancelable; `dice_string_buf`, `hash`/`ctx` en `DICE_STRING_INPUT`, `PROCESS_TRIPLE`, `apply_1word_xor` (`xor_mask`) y `SHOW_CARD_ENCODING` `BACK_BT` dejan copias temporales; varios puntos usan `memset(..., 0, ...)` en lugar de `memzero()`.
- **Remediación:** Aplicar `memzero()` sistemáticamente antes de retornar en cada función listada, limpiar `fountain_large_buffer()` y `card_history_*` en `session_wipe()`, limpiar `scan_rx_ring` en `qr_read_raw()`/`reader_wipe()`, y sustituir todos los `memset(..., 0, ...)` sobre secretos por `memzero()`.

---

### [IND-M12] Integridad y Ordenación del Registro de Ajustes en Flash (`settings.c`)
- **Ubicaciones:** `SW/src/settings.c:35-55, 62-77, 85-95`
- **Análisis:**
  1. `is_valid()` verifica `r[2] == ~r[1]` para el byte bajo de banderas, pero **`r[3]` (iteraciones KEF) carece de byte de complemento**, por lo que una escritura interrumpida en `r[3]` puede validarse y degradar `kef_steps`.
  2. `scan()` registra el *primer* slot en blanco encontrado: si un fallo dejara un hueco en `k` anterior a un registro válido en `k+1`, `settings_save()` escribiría en `k` quedando sombreado permanentemente por `k+1`.
  3. `nvm_execute()` llama incondicionalmente a `__builtin_enable_interrupts()` al salir sin restaurar el estado previo.
- **Remediación:** Guardar `(uint8_t)~r[3]` en `r[4]` y verificarlo en `is_valid()` (manteniendo retrocompatibilidad cuando `r[3] == 0xFF && r[4] == 0xFF`), calcular `first_blank = last_non_blank + 1` y guardar/restaurar `Status.IE` en `nvm_execute()`.

---

### [IND-M13] Seguridad de Archivos SD (`sd_files.c`), Escritura Cruda y Limitación FTL en `WIPE ALL CARD`
- **Ubicaciones:** `SW/src/sd_files.c:115-188, 229-289`, `SW/src/main.c:3879-3926, 10986-11004, 12334-12385`
- **Análisis:**
  1. Los nombres LFN devueltos de una tarjeta FAT no confiable no filtran `/`, `\`, `:` ni caracteres de control antes de reutilizarse en `sd_files_new_name()`.
  2. En `sd_files_save()`, si `sector_budget` se agota, `f_unlink(name)` en la línea 287 falla silenciosamente dejando un archivo corrupto mientras la UI indica `"FILE REMOVED, TRY AGAIN"`.
  3. `sd_files_unmount()` no cierra `file`, no limpia `card_ready` ni `fs.win[512]`, y los flujos de lectura (`load_psbt_from_sd`, `import_descriptor_from_sd`) no desmontan el volumen al salir.
  4. `sd_write_seed()` no lee de vuelta ni compara el sector escrito (a diferencia de `sd_write_kef()` y `sd_initialize_card()`).
  5. `sd_write_block()` usa un bucle fijo `wait = 100000` (~133 ms a ~6 MHz SPI), por debajo de los 250–500 ms permitidos por la especificación SDHC/SDXC; y en tarjetas SDSC `sector * 512` no comprueba `< 0x800000`.
  6. `WIPE ALL CARD` sobrescribe sectores lógicos con `0xAA` y anuncia `"SECURE WIPE FINISHED"`, pero en tarjetas NAND flash con *wear-leveling* (FTL) y bloques reasignados, la sobrescritura lógica por SPI no garantiza la destrucción física de semillas no cifradas escritas previamente.
- **Remediación:** Sanitizar nombres FAT en `sd_files.c`, reiniciar `sector_budget` antes de `f_unlink()` y comprobar su retorno, limpiar `fs` en `sd_files_unmount()` y llamarlo en lecturas, añadir verificación de lectura en `sd_write_seed()`, cambiar el timeout de `sd_write_block()` a `>= 500 ms` basados en core timer, y advertir explícitamente sobre FTL/destrucción física en `WIPE ALL CARD`.

---

### [IND-M14] Consideraciones de Seguridad Hardware (`Seedmate 2_0 Schematics.PDF`)
- **Ubicación:** `HW/Processor PCB/sch/Seedmate 2_0 Schematics.PDF`
- **Análisis:**
  - **Sin Elemento Seguro ni TRNG hardware:** El `PIC32MM0256GPM036` no dispone de generador físico de números aleatorios ni almacenamiento resistente a ataques físicos, lo que hace crítica la entropía manual y las contramedidas de canal lateral en software (`IND-C3`, `IND-H9`).
  - **Escáner QR GM861S en UART bidireccional (`P2`):** Es un módulo con MCU y firmware propietario conectado por `UART_RX` (`RA9`) y `UART_TX` (`RA1`). Aunque el firmware de Seedmate no transmite secretos por TX y desactiva códigos de configuración en RAM (`gm861_lock_setting_codes()`), el módulo debe tratarse como periférico *no confiable* frente a inyección de tramas malformadas (`IND-H5`, `IND-H6`, `IND-H18`).
  - **Sin interruptor anti-tamper y con pads ICSP `P1` en placa:** Refuerza la criticidad de `IND-C1` y `IND-C2`.
  - **Oscilador interno FRC sin cristal externo:** El temporizador `TMR1` y el núcleo comparten exactamente el mismo reloj interno, reduciendo el *jitter* real entre lecturas consecutivas en bucles síncronos.
- **Remediación:** Mantener el diseño *stateless* (sin semillas en Flash), activar `CP = ON` + palabras alternativas, endurecer todos los parsers de entrada procedentes de `UART2`, y considerar en futuras revisiones de PCB (v3) un diodo/circuito de ruido térmico en un pin ADC libre (o un Elemento Seguro) para entropía hardware y autenticación de arranque.

---

## 5. Hallazgos Bajos e Informativos (LOW / INFO)

### [IND-L1] Bugs Funcionales y de Bordes en `main.c` y `screens.c`
- **QR BIP39 en mayúsculas roto (`SW/src/main.c:1104`):** `if (c >= 'A' && c <= 'Z') c = c - ('a' - 'A');` resta 32 en vez de sumar 32 (`'A'` → `'!'`). Debe ser `c = (char)(c + ('a' - 'A'));`.
- **Entropía parcial al fallar `validate_and_load_qr()` (`SW/src/main.c:1060-1119`):** No borra `data_array_256b` ni `tmp_word[16]` en retornos `false`.
- **`SD_page` sin límite superior y `black_screen()` invertido (`SW/src/main.c:12651, 12668, 12821, 12830-12831, 12835, 12905`):** Permite navegar más allá del slot 200 hacia el Vault/FAT; en `SEL_SD_BLOCK_XOR` `LEFT_BT`, `black_screen()` se ejecuta después de dibujar el menú.
- **`bip85_index++` sin tope (`SW/src/main.c:11952`, `SW/src/screens.c:1715, 1726`):** Desborda `char text[24]` en `print_derive_info()` al alcanzar 8 dígitos (`10,000,000`).
- **`not_this[26]` sin margen (`SW/src/main.c:7477, 7483-7485`):** Encaja exactamente en 26 bytes para `"NOT A UR:CRYPTO-OUTPUT QR\0"`; cualquier tipo UR más largo (como `UR:CRYPTO-ACCOUNT/`) desbordaría la pila.
- **`check_scanned_address()` (`SW/src/main.c:8225-8244`):** Si `qr_read_raw()` retorna `-1` (QR demasiado largo), informa `"NO QR DETECTED"` en lugar de `"QR TOO LONG"`.
- **`PROCESS_WIPE_SD` (`SW/src/main.c:12356`):** `u16_to_str(sector / 2048u, line)` trunca visualmente tarjetas SDXC > 64 GB (`65536 MB`).

### [IND-L2] Bordes Menores en Librerías Criptográficas y Decodificadores
- `SW/src/crypto/segwit_addr.c:59-84, 95-142, 181`: `segwit_addr_encode()` omite `witver < 0` (valores negativos podrían codificar v1+ con Bech32 en vez de Bech32m); `bech32_encode()` acepta `hrp` vacío y `BECH32_ENCODING_NONE`; `bech32_decode()` no verifica longitud > 90 por sí misma.
- `SW/src/crypto/bip32.c:64-66, 101-126`: Reintento no estándar ante `I_L >= n` y falta comprobación `bn_is_less(&a, &order)` sobre la clave padre en `hdnode_private_ckd()`.
- `SW/src/main.c:10537-10546` (`nostr_keys_run`): Ignora el valor de retorno de las 5 llamadas a `hdnode_private_ckd()` y `hdnode_fill_public_key()`; `SW/src/nostr.c:33` usa `acc = 0;` (dead-store).
- `SW/src/sha256.c:49, 101-103`: `(data[j] << 24)` promueve a `int` con signo (UB si `data[j] >= 0x80`); bucle de actualización con índice de 32 bits frente a `size_t len`.
- `SW/src/sha512.c:185`: `if (Context->curlen > sizeof(Context->buf))` debe ser `>=` (con `curlen == 128` entraría en bucle infinito).
- `SW/src/bbqr.c:70`: `n * 5 / 8` puede desbordar `uint32_t` en uso como librería independiente.
- `SW/src/ur_encode.c:331-348`: `ur_decode_single()` asume entrada terminada en NUL (añadir parámetro `bw_len`).
- `SW/src/psbt.c:685-717`: `psbt_base64_feed()` acepta padding anómalo (`====`) y bits sobrantes no nulos.

### [IND-L3] Configuración de Compilación, Linker e Higiene del Repositorio
- `bootloader/nbproject/configurations.xml`: `-Wall`, `-Werror`, `--check-sections` y `-DNDEBUG` están desactivados; ambos proyectos dejan vacío `-fstack-protector-strong`.
- `bootloader/.../p32MM0256GPM036.ld`: `boot_ui_code_mem` solapa `debug_exec_mem` sin `ASSERT(!DEFINED(_DEBUGGER))`; `SW/.../p32MM0256GPM036.ld:91-94` coloca `.simple_tlb_refill_excpt` en `kseg0_program_mem`.
- `bootloader/src/main.c:24`: `#include "boot_lms.c"` directo fuera de `configurations.xml`; `pffconf.h:13` mantiene `PF_USE_DIR = 1` sin uso.
- **Higiene del repositorio:** Presencia de `SW.zip` (3,4 MB de respaldo antiguo con `.clinerules` y `.generated_files`), `bootloader/pff3a.zip`, `bootloader/src/mainold.c`, `bootloader/src/config/default/initialization.c.bak`, copias duplicadas `bootloader/src/{SPI,TFT}.{c,h}`, ficheros locales de IDE (`nbproject/private/private*.xml`), ~20 ejecutables `.exe` compilados en `SW/test/` y `bootloader/test/`, y firmwares de diagnóstico en `SW/BIP39_MCC.X/dist/test/*.hex`. Recomendación: eliminar artefactos binarios/respaldos del árbol fuente y añadir compilación reproducible verificada por CI.

### [IND-L4] Endurecimiento Adicional de Bootloader y PRNG
- `SW/src/main.c:78, 7969`: Eliminar `#include "prng.h"` y la función muerta `test_prng_to_screen()` de `main.c`, y renombrar `prng_next()` a `ur_fountain_prng_next()` para evitar cualquier uso criptográfico accidental de Xoshiro256**.
- `bootloader/src/boot_lms.c:118`: Sustituir `memcmp()` por comparación en tiempo constante y códigos de retorno no triviales (p. ej. constante mágica de 32 bits) para endurecer la decisión de firma frente a inyección de fallos.
- `bootloader/src/boot_sha.c:26`: Ampliar `total_len` a `uint64_t` y corregir comentario obsoleto en `boot_sha.h:9`.
- `bootloader/src/hex_flash.c:206-232`: Añadir `NVMKEY = 0;` antes de `0xAA996655` en `nvm_execute()` y guardas internos de rango físico en `nvm_erase_page()` / `nvm_write_dw()`.

### [IND-L5] Discrepancias entre Documentación y Código
- `README.md:44, 57-61`: Todavía referencia el MCU v1 (`PIC32MM0064GPL028`), `WjCryptLib-master/` y `SD/`, obsoletos en v2 (`PIC32MM0256GPM036`, `crypto/`, `fatfs/`).
- `SW/docs/vault.md`: Afirma lectura sin marcador y con cabecera dañada (`lines 102-104`), visualización de `"+n OTHERS"` (`lines 145-146`) y cancelación con `BACK` durante `vault_scan()` (`lines 285-287`), ninguna implementada en `main.c` / `vault.c`.
- `SW/docs/kef.md:101`: Aún indica 100.000 iteraciones por defecto frente a las 10.000 reales (`kef.md:3`, `main.c:938`).
- `SW/signatures/SIGNATURES.md:51, 100-111`: Recomienda verificar el SHA-256 de `lms_sign.html` contra el hash contenido en `SIGNATURES.md` copiado en el **mismo** USB; un atacante que altere el USB puede modificar ambos. El operador debe cotejar el hash contra una copia independiente/impresa.

### [IND-L6] Auditoría de Herramientas HTML Offline
- `SW/signatures/lms_sign.html`, `SW/tools/ur_psbt_animator.html`, `SW/docs/validation/firmware_validation.html`, `SW/docs/manual/quick_guide.html`:
  - Todas las herramientas interactivas definen una política **CSP estricta (`default-src 'none'`)**, sin peticiones de red ni dependencias CDN externas.
  - No se detectaron vulnerabilidades XSS explotables (`lms_sign.html` usa exclusivamente `textContent`/`createElement`; `firmware_validation.html` escapa con `esc()` todas las entradas dinámicas).
  - *Nota operativa:* En `lms_sign.html`, las palabras BIP39 introducidas en `<textarea>` generan cadenas JS inmutables en memoria del navegador que no pueden sobrescribirse de forma garantizada hasta cerrar el proceso del navegador (mitigado parcialmente por el uso en máquina *air-gapped* / Live OS sin persistencia).

---

## 6. Controles de Seguridad Verificados Positivamente

Para contextualizar el riesgo real, se verificaron correctamente implementados los siguientes controles:
- **Conformidad criptográfica base:** LMS/LM-OTS (`boot_lms.c`, `lms_sign.html`) cumple RFC 8554 Algoritmos 4b y 6a; `boot_sha.c` cumple FIPS 180-4; RFC 6979, BIP146 (low-S), low-R grinding, BIP143, BIP341 (Taproot compromete todos los importes y scriptPubKeys) y BIP340 están matemáticamente bien implementados; `psbt_ecdsa_sign()` y `psbt_taproot_sign()` verifican toda firma antes de liberarla.
- **Límites monetarios y SIGHASH en PSBT:** `psbt_get_totals()` aplica `PSBT_MAX_MONEY` (21M BTC) evitando desbordamientos de 64 bits en comisiones/totales; `SIGHASH_NONE`, `SIGHASH_SINGLE` y `ANYONECANPAY` son rechazados en política y en sighash; los mapas PSBT rechazan claves duplicadas.
- **Mitigación TOCTOU en 2 pasadas del bootloader:** La re-verificación de `written_hash == file_hash` antes de `hexflash_commit()` impide que una tarjeta SD maliciosa que entregue un `UPDATE.HEX` distinto en la Pasada 2 logre grabar el vector de reset y ejecutarlo.
- **Ausencia de funciones inseguras y memoria dinámica:** Sin `malloc`/`free`, `sprintf`, `gets`, `rand()` ni `srand()` en firmware; `prng.c` (Xoshiro256**) está estrictamente aislado a códigos fuente BC-UR.
- **Entropía manual y sanitización de pantalla:** Mapeos de dados, monedas y cartas matemáticamente insesgados con pruebas chi-cuadrado y de rachas ($p = 0.001$); `TFT.c:drawChar()` filtra caracteres fuera de `0x20..0x7E` a `'?'`; `tinflate.c` detiene bombas de compresión DEFLATE en el límite `dest_end`.
- **Aislamiento de buses y escáner:** SPI1 (TFT) y SPI3 (SD) totalmente independientes; UART2 TX no emite secretos; `gm861_lock_setting_codes()` bloquea códigos de configuración del escáner en RAM.

---

## 7. Hoja de Ruta Priorizada de Remediación

### Prioridad 0 — Correcciones Inmediatas (Antes de cualquier release de producción)
1. **Protección MCU y Bootloader (`IND-C1`, `IND-C2`, `IND-H3`, `IND-H4`, `IND-H15`):** Activar `CP = ON` y programar las palabras alternativas (`AFSEC`/`AFICD`); añadir verificación SHA-256 de la Flash de app en cada arranque; rotar la clave LMS de producción e implementar época mínima anti-rollback; reservar `UPDATE_FLAG_ADDR` fuera del stack en ambos linker scripts; eliminar interrupciones/EVIC del bootloader y borrar `0x1D003800` primero con `fail_app_erased()` haciendo siempre `software_reset()`.
2. **Shamir y Entropía (`IND-C3`, `IND-H8`):** Bloquear `SSS_K > SSS_N` en `SEL_KN` y `sss_split_kofm()`; ocultar hex de `TMR1` en `TMR_INPUT`; exigir umbral mínimo de entropía + *hedging* con `c0` y `_CP0_GET_COUNT()` en `expand_sss_coefficients()`; limpiar/avanzar `sss_entropy_pool` en `kef_new_iv()`.
3. **Bugs críticos de sesión y ajustes (`IND-H1`, `IND-H2`, `IND-H11`):** Ejecutar `secrets_wipe()` antes de esperar `OK` en `idle_recover()`; cambiar `(uint8_t)` a `(uint16_t)` en `idle_setting_run()`; limpiar `buffer[512]` en `print_SD_preview()`/`load_and_verify_sd_slot()` y claves previas en `DERIVE_WORDS`/cambio de passphrase.
4. **Seguridad de memoria (`IND-H5`, `IND-H6`):** Corregir los 4 desbordamientos de búfer (`psbt_view_flow`, `psbt_plan_signing`, `descriptor_check`, `qrcode_initBytes`), las 3 lecturas OOB (`psbt_keypath_has_coin`, `ecdsa_read_pubkey` `0x04`, `read_cbor_int`) y los 2 overflows en `descriptor.c` (`read_uint`, `cbor_skip`).

### Prioridad 1 — Seguridad Transaccional, Vault/KEF y Canales Laterales
5. **PSBT y WYSIWYS (`IND-H7`, `IND-H17`, `IND-M8`, `IND-M9`):** Aplicar `LEGACY NEEDS PREV TX` sobre todos los inputs; exigir `NON_WITNESS_UTXO` en SegWit v0 multi-input; paginar advertencias de `psbt_confirm_signing()`; mostrar `LOCKTIME` y scripts `OP_RETURN`/no estándar; endurecer `psbt_check_owner()`, `psbt.c` y `descriptor.c`.
6. **Criptografía y zeroización (`IND-H9`, `IND-H10`, `IND-M10`, `IND-M11`):** Hacer constante `gf_mul()` en `gf128mul.c`; restaurar `point_select()`, *Z-blinding* y cegado en `bn_inverse`; validar `tag_len` y borrar texto plano/`local_tag` en fallo AES-GCM; añadir `memzero()` en `sha256`, `sha512`, `aes*`, `psbt_sign`, `eval_poly_block`, `screens.c` y `qrcode.c`; corregir `bip85.c` (`res == n`) y `aesgcm.c` (`BRG_UI64`).
7. **Vault, KEF y SD (`IND-H12`, `IND-H13`, `IND-H14`, `IND-M12`, `IND-M13`):** Proteger `write_counter` frente a overflow y vincular Parte 2 de descriptores; elevar KEF por defecto a ≥ 100.000 iteraciones (o alerta explícita); re-verificar tarjeta SD tras `OK` en `sd_save_file()` y `vault_create()`; añadir byte de complemento a `rec[3]` en `settings.c`; sanitizar LFNs y ampliar timeout de `sd_write_block()`.
8. **Parsers e ISR (`IND-H18`, `IND-H16`):** Endurecer `fountain.c`, `sampler.c`, `scan_rx_callback()` (manejo de `UART2_ErrorGet()`), `qr_read_raw()`, stack de `scan_ur_message()`/`tinflate`, y bloquear índices no registrados en `lms_sign.html`.

### Prioridad 2 — Endurecimiento del Sistema y Mantenimiento
9. **Bootloader y MCU (`IND-M1`–`IND-M7`):** Verificar lectura de `NVMBWP`/`NVMPWP`; endurecer parser Intel HEX y `warn_unofficial()`; limpiar traspaso Bootloader → App; activar `FWDTEN` y borrado de secretos en excepciones/`tc_fault_handler`; corregir `disk_initialize()`/`pff.c`.
10. **Calidad y Repositorio (`IND-L1`–`IND-L6`):** Corregir bugs menores (`main.c:1104`, `bip85_index`, `SD_page`, `segwit_addr.c`, `sha256.c`, `sha512.c`), activar `-Wall -Werror`, limpiar `SW.zip` y binarios compilados del repositorio, y alinear `README.md`, `vault.md`, `kef.md` y `SIGNATURES.md`.
