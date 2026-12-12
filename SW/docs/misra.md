# MISRA C:2012 - baseline of the project's own code

First run on 2026-12-12 (SR-QUA-003: the project's own code shall follow
MISRA C:2012, every rule not followed being a recorded deviation; phase 2 of
the quality programme).

## How

`test/misra/run_misra.py`: cppcheck 2.21 with its `misra.py` addon, on every
`.c` of `src/` that the project wrote (and the headers they include from
`src/`), not the third party code listed in `THIRD_PARTY_NOTICES.md`
(`sha256.c`, `sha512.c`, `crypto/`, `SSS/`, `QRCode-master/`, `fatfs/`,
`tinf/`, the generated `config/`). The rule texts are licensed and not
included: the findings name the rule number. All of them are in
`test/misra/out/findings.txt` (file:line rule), made again by the script.
cppcheck does not have the XC32 headers, which gives some false findings
(rule 17.3 below); it is a first look, not a certified checker.

**7016 findings** in 30 files: main.c 3966, descriptor.c 565, psbt.c 461, screens.c 435, TFT.c 179, psbt_sign.c 177, vault.c 163, kef.c 136, snake.c 127, recovery.c 123, bbqr.c 120, sd_files.c 112, ur_encode.c 93, fountain.c 78, screens.h 53, bip85.c 43, settings.c 39, kdf.c 37, sampler.c 27, prng.c 20, wordpack.h 18, bytewords.c 14, nostr.c 8, SPI.c 5, ff_ascii.c 5, EFF_short.c 4, recovery.h 4, TFT.h 2, descriptor.h 1, vault.h 1.

## By rule

| Rule | Category | Findings | Proposed disposition |
|---|---|---|---|
| 10.4 | Required | 1507 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 15.6 | Required | 1218 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 12.1 | Advisory | 1081 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 15.5 | Advisory | 801 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 17.7 | Required | 583 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 17.3 | Mandatory | 312 | Tool artifact: cppcheck has no XC32 headers (xc.h, the plib), so their functions look undeclared; the build uses -Wall -Werror, where an implicit declaration is an error. None real. |
| 12.3 | Advisory | 167 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 11.8 | Required | 138 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 13.3 | Advisory | 135 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 15.7 | Required | 126 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 8.4 | Required | 103 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 18.4 | Advisory | 99 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 7.4 | Required | 81 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 17.8 | Advisory | 75 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 14.4 | Required | 75 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 10.1 | Required | 75 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 10.8 | Required | 73 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 10.3 | Required | 60 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 8.9 | Advisory | 37 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 8.11 | Advisory | 32 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 7.3 | Required | 30 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 8.2 | Required | 27 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 15.1 | Advisory | 18 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 7.2 | Required | 17 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 15.4 | Advisory | 17 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 10.6 | Required | 16 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 14.2 | Required | 13 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 21.16 | Required | 10 | To review one by one (list in test/misra/out/findings.txt). |
| 10.7 | Required | 9 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 13.4 | Advisory | 9 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 21.14 | Required | 8 | To review one by one (list in test/misra/out/findings.txt). |
| 20.1 | Advisory | 7 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 11.4 | Advisory | 7 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 10.2 | Required | 6 | Proposed deviation (required, project-wide practice): to be stated with its reason and its compensation (-Wall -Werror, the benches, the hostile and fuzz suites). |
| 12.2 | Required | 5 | To review one by one (list in test/misra/out/findings.txt). |
| 13.5 | Required | 5 | To review one by one (list in test/misra/out/findings.txt). |
| 9.3 | Required | 5 | To review one by one (list in test/misra/out/findings.txt). |
| 17.1 | Required | 5 | Proposed deviation: fmt() in screens.c uses va_arg for %s / %u only (flash audit A11, it replaced 56 strcpy / strcat runs); every format string is a literal of the firmware. |
| 3.1 | Required | 4 | To clean: commented-out code blocks in main.c (an old RIPEMD160 test, a passphrase title) and comments that quote "/*" in descriptor text. |
| 11.3 | Required | 3 | To review one by one (list in test/misra/out/findings.txt). |
| 16.3 | Required | 3 | To review one by one (list in test/misra/out/findings.txt). |
| 11.5 | Advisory | 2 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 20.10 | Advisory | 2 | Proposed deviation (advisory, project style): not followed in the code base; no safety effect found. |
| 21.15 | Required | 2 | To review one by one (list in test/misra/out/findings.txt). |
| 16.4 | Required | 1 | To review one by one (list in test/misra/out/findings.txt). |
| 21.4 | Required | 1 | Proposed deviation: setjmp/longjmp is how AUTO UNLOAD leaves any flow (idle_recover() wipes all after it; simulator scripts idle.txt, idle_recovery.txt). |
| 8.10 | Required | 1 | To review one by one (list in test/misra/out/findings.txt). |
| 18.8 | Required | 1 | Fixed on 2026-12-12: the one array sized by its input (b58enc() in main.c) is now fixed, 183 bytes, with a check. |
| 9.2 | Required | 1 | To review one by one (list in test/misra/out/findings.txt). |
| 13.1 | Required | 1 | To review one by one (list in test/misra/out/findings.txt). |
| 2.2 | Required | 1 | To review one by one (list in test/misra/out/findings.txt). |
| 11.6 | Required | 1 | To review one by one (list in test/misra/out/findings.txt). |

## Decisions for the owner

- Which of the proposed deviations to accept (the advisory style rules as a
  group, the required rules followed nowhere in the code base, rule 17.1 for
  `fmt()`, rule 21.4 for AUTO UNLOAD), recorded in the SPAP section on
  deviations or in `docs/qa/deviations-and-waivers.md`.
- Which required rules to bring the code to, file by file, starting with the
  critical files (`psbt.c`, `psbt_sign.c`, `descriptor.c`, `vault.c`,
  `kef.c`): each change is a change of the firmware, with its build, benches
  and device tests.
