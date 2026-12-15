# VaultOS R3: Nonce Construction Review (design note only)

Status: design review. **No code implements the candidate below.** The current
TRNG-only nonce stays in place. **Storing real secrets stays BLOCKED.**

## Verdict

| Question | Answer |
|---|---|
| Replace the TRNG-only nonce now? | **NO-GO** |
| Keep TRNG-only nonce for synthetic test data? | **GO**, with the per-key cap below |
| Allow real secrets on this design? | **NO-GO** (blocked) |

## Current construction

`vault_record_encrypt` takes 12 bytes from `trng_generate(words, 3)` and uses
them as the AES-CTR nonce (IV = nonce || 32-bit counter starting at 0). The
record MAC is HMAC-SHA256 over the header, nonce and ciphertext.

Facts that limit it:

- Nonce quality depends entirely on the TRNG. The TRNG health test is off
  (the control bits are undocumented and must not be enabled), and only a
  degenerate-output screen exists (`TRNG_ERR_DEGENERATE`). The raw entropy
  quality of the silicon source is unmeasured.
- A repeated 96-bit nonce under the same key leaks the XOR of two plaintexts
  (CTR keystream reuse). The MAC does not prevent that.
- Birthday bound for n random 96-bit nonces: collision probability about
  n^2 / 2^97. At n = 2^20 that is about 2^-57 for an ideal source. A
  non-ideal source, a stuck or biased TRNG, or a host-side replay of state
  changes this, and the bound proves nothing about the real device.

## Candidate considered

```
nonce = trunc96( HMAC-SHA256( K_nonce, 0x01 || len(4) || payload || trng_words(12) ) )
```

`K_nonce` is a key separated from the encryption and MAC keys by HKDF (a new
info string). The payload is the bound plaintext (slot || generation || data).

What it would give: if the TRNG fails in a way that repeats its output
(stuck at a constant), two different payloads still get different nonces,
because the payload is hashed in. Identical payload plus identical TRNG
output would give an identical nonce, which then only reveals that the two
plaintexts are equal.

What it does **not** give, and must not be claimed to give:

- **No uniqueness guarantee.** Truncation to 96 bits means collisions remain
  possible. The construction is a randomised-hash construction, not a counter.
- **No misuse resistance in the SIV sense.** It is not a full SIV: the MAC is
  separate, the nonce is truncated, and the TRNG input is still required. If
  the TRNG repeats and the payload repeats (same slot, same generation, same
  data), the nonce repeats. That case reveals equality only.
- Nothing about a TRNG that is biased but not constant. Mixing a biased
  source through HMAC does not add entropy.
- A mistake in `K_nonce` handling (derived from the same master) leaks only
  nonce-level information, but it adds one more key-schedule step and one
  more HMAC per encryption (about 2 extra compression-function calls on the
  hardware SHA engine, plus the engine timeout paths that already exist).

## Cost and risk of adopting it

- Changes `vault_record.c` (the record engine) and the key schedule. Both are
  approved and tested; every record test and the store tests would need
  re-baselining (HMAC call counts, fault-injection schedules).
- Adds a new failure mode (extra HMAC) inside the encryption path.
- Does not remove the need for a monotonic counter if uniqueness is required.
  Hardware one-way counters are forbidden, and ordinary RRAM counters can be
  rolled back, so a counter-based nonce is not available for the MVP.

## Decision for Batch 1

1. **Keep the TRNG-only nonce** unchanged for synthetic data. Batch 1 does not
   touch `vault_record.c`, `trng.c` or `aes.c`.
2. **Cap: at most 2^20 encryptions per key** (per vault, per master secret).
   Enforcement needs a counter that survives power cycles; none exists that an
   attacker cannot reset. So the cap is a **policy for test data**, not a
   mechanism. Each FORMAT starts a new key epoch only if the master secret
   changes; the cap applies per master secret.
3. The candidate hardening stays a **proposal**. Revisit after:
   - TRNG output has been measured on the real device (bias, stuck-at, restart
     behaviour), and
   - a rollback-resistant counter exists, or the design moves to a
     deterministic nonce with an authenticated counter.
4. **Real-secret storage stays BLOCKED** until the above is resolved, the
   unknown hardware properties (RRAM erase value, page-write atomicity, power
   loss behaviour, endurance) are measured, and a hardware validation pass has
   been done and reviewed.

## Out of scope here

No implementation, no test, no change to `vault_record.*`, `trng.c`, `aes.c`
or any firmware build output. This note does not claim any property of the real
hardware.
