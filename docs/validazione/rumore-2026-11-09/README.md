# Noise measurement for chapter 5 (9 November 2026)

## Why it was redone
- The earlier table 5.2 values (2.880 digits up to 13,25 U, 272 payloads up to 6,17 U, 24 identity digits up to 0,67 U, 122 and 232 controls, modulus-switch RMS 4,07 U on 64 points per family) had no surviving source: the scripts, the records and the session log contain only summaries of them.
- The 272, 122 and 232 counts were partial samples with no record of how they were chosen.
- The claim "payloads have even smaller errors" turned out to be false once all payloads were measured.

## How
`varco/core` gets a trace that exists only under `cfg(test)`, in `src/probe.rs`. It records the intermediate ciphertexts at four points of the actual circuit:
- the score nibbles after Head Start extraction (`tournament.rs`);
- the comparison control after the centered key switch, as read by the refresh;
- the refreshed control after the second key switch, as read by the selection;
- every selected payload (`select.rs`).

The production build is unchanged. The existing 26 unit tests pass.

The test `src/noise_diagnostics.rs` (ignored by default) decrypts these values with the secret keys:
- **Score nibbles and payloads:** error against the nearest multiple of 2^59, in U = 2^52. For the score nibbles, the decoded scores are also checked against the plaintext scores up to the public offset (987).
- **Controls:** the rotation index after the standard rounding switch to 4096, against the nominal 128k − 64 (refresh) or 512/1536 (selection, window radius 127).
- **Modulus-switch rounding:** the index minus the phase before the public mean correction, recomputed from the mask.
- **Answer:** the decoded code against the oracle. The circuit itself checks its operation counts.

`data.txt` holds the public-120 gallery (threshold 273) and four app-computed queries (ParityHarness vectors from `tesi/revisioni/2026-11-05/parita-catena-app/raw/swift-portraits.jsonl`):
- Albert Einstein, code 1;
- Marie Curie, code 2;
- Buzz Aldrin, code 0, since he is only in public-128;
- Michael Collins, code 0, since he is only in public-128.

To run it:

```
cd varco
VARCO_NOISE_FAMILIES=4 VARCO_NOISE_DATA=…/data.txt cargo test --release -p varco_core noise -- --ignored --nocapture --test-threads=1
```

## Runs (fresh key families each time)

| Run | Families | Digits max | Payloads max | ID max | Control max err | Refreshed max err | MS rounding RMS |
|---|---|---|---|---|---|---|---|
| run1 | 2 | 13,29 U | 13,23 U | 0,55 U | 15 | 15 | 6,09 U (wrong metric: mean correction not removed) |
| run2 | 2 | 12,15 U | 12,17 U | 0,50 U | 15 | 16 | 4,21 U, mean 0,04 |
| run-final | 4 | 11,95 U | 12,05 U | 0,68 U | 17 | 17 | 4,24 U, mean −0,03 |
| run3 | 2 | 13,73 U | 12,51 U | 0,58 U | 18 | 15 | 4,26 U, mean 0,14 |

Per request:
- 360 digits, 509 payloads (equal to the 509 PFKS of the operation ledger);
- 120 controls and 120 refreshed controls;
- 3 identity digits.

Every request decoded the expected code, and every decoded score matched the plaintext.

## What the thesis reports (chapter 5, table 5.2, commit after 8c78adc)
- The maxima are taken over all 10 families (40 requests), because run1's measurements other than the MS rounding are valid:
  - digits: 14.400, up to 13,73 U;
  - payloads: 20.360, up to 13,23 U;
  - identity digits: 120, up to 0,68 U;
  - controls: 4.800, up to 18 positions (tolerance 63);
  - selections: 4.800, up to 17 positions (window 127).
- The MS rounding is taken over the 8 families measured with the corrected metric: 7.680 points, RMS 4,24 U, mean 0,03 U, model √(1/12 + 859/48) = 4,24 U.
- The margin left is 64 − 13,73 = 50,27 U, about 78%. Chapter 6 now says "circa quattro quinti" instead of "oltre".
