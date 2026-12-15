# VaultOS: Recovering from a Forged or Mismatched Metadata Binding

Status: **design proposal only.** Nothing here is implemented. No device
command is added in R6.

## The problem

Each VOSS metadata copy carries a binding tag: an HMAC under a key derived
from the master secret. The tag covers the format ID, begin_seq, vault ID,
versions, salt and verifier. If an attacker, or a fault, produces metadata
that is structurally valid (good CRCs, consistent copies) but whose tag does
not verify, the session goes into this state:

- The layout scan reports PROVISIONED, so the vault is not in RECOVERY_REQUIRED.
- `UNLOCK` fails with the generic `301 UNLOCK_FAILED`. That error deliberately
  looks the same as a wrong secret.
- `FORMAT REQUEST` is refused, because the layout looks healthy.
- `WIPE REQUEST VAULT` needs a successful unlock.

The result is a vault that stays locked with no way back.

## Two situations that must be kept apart

| Situation | What the owner has | Can the data come back? |
|---|---|---|
| **A. Metadata damage or forgery.** The record cells are intact; the salt, verifier or tag were altered or replaced. | The correct bundle (master secret, salt, vault ID) | **Possibly.** If the original salt is known, the keys can be re-derived and the existing ciphertext may still authenticate. |
| **B. The original master secret is lost.** | No correct bundle | **No.** The ciphertext cannot be decrypted by anyone. Recovery can only give a fresh, empty vault. |

The device cannot tell A from B. A wrong secret and a forged tag look the
same on purpose, so that guessing gains no information. Any recovery design
must therefore treat a locked-state reformat as **data-destroying** unless
the owner proves knowledge of the original secret.

## Proposal

### 1. Repair with the original bundle (situation A, non-destructive)
- New command, idea only: `META REPAIR` with the vault ID, salt and master
  secret, sent through the same non-echoing channel as UNLOCK.
- The device derives keys from the *supplied* salt. It accepts the repair
  only if at least one existing record cell authenticates under those keys
  with a valid slot/generation binding. That proves the supplied secret is
  the one that wrote the data.
- It then writes a fresh metadata copy (sequence + 1) with a new verifier and
  a new tag, bound to the current descriptor, using the normal two-copy write
  rules.
- If no cell exists to prove the secret (an empty vault), repair is refused.
  A reformat loses nothing in that case.
- Nothing is deleted. Failure leaves everything as it was.

### 2. Locked-state reformat (situation B, destructive)
**Eligibility:** only when the session is LOCKED, the descriptor scan is
COMPLETE and consistent, the metadata is structurally valid but no unlock has
succeeded, and there have been at least N failed UNLOCK attempts in this
session. The attempt count is only a usability speed bump, not a security
control.

**Descriptor validation:** the same `vm_scan` rules as today. UNSUPPORTED
layouts are never eligible. Read errors abort and are never treated as
damage.

**Two-step confirmation:** `RECOVER REQUEST REFORMAT` returns a code bound to
the operation and the current format ID. `RECOVER CONFIRM <code>` follows the
existing rules: single use, 60 s TTL, and invalidated by any other command,
LOCK, disconnect or a state change. The confirmation must state plainly that
**all stored data becomes unreadable**.

**Ciphertext preserved until confirmation:** the REQUEST step only reads.
Until CONFIRM, the existing cells and both metadata copies stay untouched, so
an owner who finds the correct bundle can still choose repair (1).

**Fresh identity:** the reformat runs the existing transactional FORMAT. That
gives a new 64-bit format ID that differs from the previous one, new
unprovisioned metadata, and EMPTY markers in every cell. The owner then
provisions with a **newly generated** bundle (R6 tool) and never reuses the
old one.

### 3. Risks of recovering without an unlock
- **Denial of service:** anyone with USB access could destroy the vault
  without knowing the secret. Today, the same attacker with RRAM write access
  can already destroy data. A USB-only attacker cannot. This feature would
  widen the destructive capability to anyone with USB access.
- **Social engineering:** a confused owner may reformat when repair would
  have worked. Mitigation: always offer repair first, and make the
  destructive confirmation text explicit.
- **Ciphertext is not erased:** markers replace headers only. Old ciphertext
  remains readable to anyone with RRAM access *and* the old keys.

### 4. Avoiding accidental reformatting
- The operation only exists in the locked, healthy-but-unauthenticated state.
- A separate command name from FORMAT, with a two-step code.
- Repair is suggested first, and the user must request the reformat
  explicitly.
- The host tool should require the user to confirm that no valid bundle
  exists.

### 5. Hardware presence
A physical presence check (a button press, or a jumper at boot) is
**recommended before the locked-state reformat ships**. It is the only
control that stops a remote or malware-driven USB attacker from wiping the
vault. The Dabao hardware's suitable inputs, and their debounce and boot
behaviour, have not been checked yet. That is an open item for a later
batch, and it needs hardware validation.

## Decision requested

1. Approve repair (1) as the preferred path.
2. Decide whether the locked-state reformat (2) may exist at all without
   hardware presence.
3. Choose a value for N, or no attempt requirement.
