# Froggy CrackMe – Writeup

**Challenge:** Froggy CrackMe – A Whisper From the Swamp  
**Platform:** Linux x86-64  
**Difficulty:** 3.3 / Quality: 3.0  
**Author:** victor (Porquinho)  
**Solved by:** Will Bates  
**Tools:** Capstone, Unicorn Engine, Z3 Solver, GDB  

---

## Initial Recon

Standard recon. Stripped 64-bit PIE ELF, dynamically linked, small binary (~9.5 KB). Ran `strings` first:

```
Froggy CrackMe (Libertas per Croack)
Name / Handle:
Serial:
Serial format: XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX
[-] Wrong incantation.
[+] The Swamp Gate opens.
. Froggy approves.
Debugger detected. The swamp rejects you.
```

So we're dealing with a name/serial keygen challenge. Serial is 4 groups of 8 hex characters separated by dashes (35 characters total, 128 bits of serial data). There's an anti-debug check to deal with too.

Quick test run to confirm behavior:

```
$ echo -e "Will\n12345678-12345678-12345678-12345678" | ./froggy_crackme
[-] Wrong incantation.
    The frogs remain silent.
```

## Anti-Debug

The binary opens `/proc/self/status` and searches for the `TracerPid:` line. If the PID is non-zero (debugger attached), it prints "Debugger detected. The swamp rejects you." and exits. I patched the conditional jump at `0x1f8a` from `je` to `jmp` (changing `0f 84` to `e9 a4 00 00 00 90`) to unconditionally skip the anti-debug block. Simple bypass.

## Serial Parsing (0x2083–0x2174)

Disassembled the serial parser. Pretty clean logic:

- Iterates through the 35-character serial string
- On `-` (0x2d): verifies 8 hex chars were consumed, increments group counter, resets char counter
- On hex chars (0–9, a–f, A–F): converts to nibble value, shifts the running group value left by 4, ORs in the new nibble
- Stores each group as a 64-bit value at `[rsp+0x50]`, `[rsp+0x58]`, `[rsp+0x60]`, `[rsp+0x68]`
- Final validation: group counter must be 3 (meaning 4 groups) and last group must have exactly 8 chars

After parsing, the groups are combined into two 64-bit values:

```
r9  = group[0] << 32 | group[1]    // first 64-bit half
r14 = group[2] << 32 | group[3]    // second 64-bit half
```

## Hash Computation (0x21e6–0x2613)

### First Hash: FNV-1a of the Name

Recognized the constants immediately:

- **Basis:** `0x14650fb0739d0383` (stored in r13)
- **Prime:** `0x100000001b3` (stored in r12)

This is FNV-1a 64-bit. The implementation is unrolled 8 bytes at a time with a scalar tail loop. Standard stuff.

After the FNV hash completes, the result in `rbp` is XORed with `0xa3b1957c4d2e1901`:

```
rbp = FNV-1a(name) ^ 0xa3b1957c4d2e1901
```

### Name Reversal

Between the two FNV hashes, the binary reverses the name string into a buffer. For short names (< 16 bytes), it uses an inline stack buffer at `[rsp+0x60]`. For longer names, it malloc's. The reversal uses SIMD byte shuffling for 32-byte chunks (`punpcklbw`/`pshufhw`/`pshuflw`/`packuswb` pattern), with scalar fallbacks for smaller tails. Verified with Unicorn that "Will" correctly reverses to "lliW".

### Second Hash: FNV-1a of the Reversed Name

Uses the same FNV-1a basis and prime (r13 was never modified between the two hashes; I verified this by tracking every instruction that touches r13 in the entire range). Result is XORed with a different constant:

```
rbx = FNV-1a(reverse(name)) ^ 0xc0d0e0f112233445
```

## Mixing Chain (0x262b–0x2731)

This is where it gets interesting. Both hash values go through a series of mixing operations, combined with the serial, and the final result is compared against a target constant.

### Step 1: Partial splitmix64 of both hashes

Both `rbp` and `rbx` go through what I initially identified as splitmix64. But here's where I hit my **first major bug**: the binary only applies **2 of the 3 splitmix64 steps**. Standard splitmix64 is:

```
x ^= (x >> 33); x *= 0x9e3779b185ebca87;   // step 1
x ^= (x >> 29); x *= 0xc2b2ae3d27d4eb4f;   // step 2
x ^= (x >> 32);                              // step 3
```

The code at `0x262b–0x2657` applies steps 1 and 2 but **skips step 3** before mixing with the serial. I initially implemented the full 3-step splitmix, which gave me wrong intermediate values. This cost me significant debugging time.

The partial splitmix outputs are stored in `rdx` (from `rbp`) and `rdi` (from `rbx`).

### Step 2: Serial XOR

```
r9  ^= rdx           // r9 = serial_hi XOR hash_mix_1
rdx >>= 32           // shift hash_mix_1 right by 32
rdx ^= r9            // rdx_final = combined value

r14 ^= rdi           // same pattern with serial_lo and hash_mix_2
rdi >>= 32
rdi ^= r14           // rdi_final = combined value
```

### Step 3: Constant cascade

The two mixed values then flow through a chain with three embedded constants:

```
rsi = 0x1337f00dcafebabe ^ rdi_final
r8  = (rsi >> 3) ^ (rsi << 17)

rdi3 = 0x2ea07040acdb444c ^ rdx_final ^ r8
r8_final = splitmix64_full(rdi3)           // THIS one is full 3-step

rdx_shifted = rdx_final << 7
rdi4 = 0x56e57f5f77891a00 ^ rdx_shifted
rsi2 = (rsi >> 5) + rdi4 + r8_final

result = splitmix64_full(rsi2)              // also full 3-step
```

### Step 4: Comparison

```
cmp result, 0xb9229933597558c9
```

If they match: "The Swamp Gate opens."

## Issues Encountered

### Issue 1: splitmix64 step count

As described above, the name hash mixing uses a 2-step splitmix (no final `>>32` XOR), while the constant cascade uses full 3-step splitmix. My initial implementation applied the full 3-step everywhere, which produced a Python result that didn't match the binary. This was the most time-consuming bug.

I caught this by doing a careful instruction-level re-read of the code at `0x262b–0x2657`. The `imul rdx, rcx` at `0x2657` is immediately followed by the serial XOR at `0x2677` - there's no `shr/xor` step 3 in between.

### Issue 2: GDB input corruption

My first GDB debugging session showed the name string as `"-e Will"` instead of `"Will"`. The shell's `echo -e` was passing the literal `-e` flag into the input stream rather than interpreting it. I switched to writing the input directly with Python's `open(..., 'wb')` which fixed the issue. Wasted a good 20 minutes chasing phantom hash mismatches from this.

### Issue 3: GDB PIE breakpoints

The binary is PIE, so setting breakpoints at raw addresses doesn't work. I had to use `info files` to get the entry point, compute the base address (`entry - 0x1e30`), and set breakpoints relative to `$base`. GDB's handling of PIE in batch mode is clunky; breakpoints would silently fail to hit without any error. I eventually fell back to Unicorn emulation for most of the verification work, which turned out to be faster anyway.

### Issue 4: Verifying the algorithm

Even after fixing the splitmix step count, I wasn't confident the algorithm was right. I used Unicorn Engine to emulate the entire validation path (0x21e6–0x2734) with hooked malloc/free calls, and compared the final `rcx` value against my Python implementation. They matched perfectly, confirming the algorithm was correct.

## The Solve

The "elegant weakness" the description hints at is structural: we have 128 bits of freedom (the serial) constraining a single 64-bit output. The equation involves splitmix64 which is non-linear but fully deterministic. Z3 handles bitvector constraints with multiplications and shifts natively.

```python
from z3 import BitVec, BitVecVal, LShR, Solver, sat

serial_hi = BitVec('shi', 64)
serial_lo = BitVec('slo', 64)

# ... build the constraint chain ...

s = Solver()
s.add(result == 0xb9229933597558c9)
s.check()  # sat in < 1 second
```

Z3 solves it in under a second for any name. The keygen computes both FNV hashes, applies the partial splitmix, builds the Z3 constraint, and extracts the serial from the model.

## Verification

Tested against the real (unpatched) binary with five different names:

```
Will         -> 00998dae-ebc87e90-c0a201fd-0b3ab74d  PASS
frog         -> 9befa3ff-f123d866-882c2277-2cbe65c8  PASS
admin        -> b889c1fa-2be722b2-61c2dc6e-6a443173  PASS
CrackMe      -> b08c81b9-3408a8b5-631450d0-7e93ceee  PASS
Porquinho    -> 991e5c67-5b1c8cff-b050fbad-696efb68  PASS
```

```
$ printf "Will\n00998dae-ebc87e90-c0a201fd-0b3ab74d\n" | ./froggy_crackme
[+] The Swamp Gate opens.
    Welcome, Will. Froggy approves.
```

## Complete Keygen

```python
#!/usr/bin/env python3
"""Froggy CrackMe Keygen"""

import sys
from z3 import BitVec, BitVecVal, LShR, Solver, sat

M = 0xFFFFFFFFFFFFFFFF

def fnv1a_64(data, basis=0x14650fb0739d0383, prime=0x100000001b3):
    h = basis
    for b in data:
        h = ((h ^ b) * prime) & M
    return h

def splitmix_2step(x):
    x = ((x >> 33) ^ x) & M
    x = (x * 0x9e3779b185ebca87) & M
    x = ((x >> 29) ^ x) & M
    x = (x * 0xc2b2ae3d27d4eb4f) & M
    return x

def z3_splitmix64(x):
    x = LShR(x, 33) ^ x
    x = x * 0x9e3779b185ebca87
    x = LShR(x, 29) ^ x
    x = x * 0xc2b2ae3d27d4eb4f
    x = LShR(x, 32) ^ x
    return x

def keygen(name):
    name_bytes = name.encode()
    rbp = fnv1a_64(name_bytes) ^ 0xa3b1957c4d2e1901
    rbx = fnv1a_64(name_bytes[::-1]) ^ 0xc0d0e0f112233445
    rdx_orig = splitmix_2step(rbp)
    rdi_orig = splitmix_2step(rbx)

    shi = BitVec('shi', 64)
    slo = BitVec('slo', 64)

    rdx_n = LShR(BitVecVal(rdx_orig, 64), 32) ^ (shi ^ BitVecVal(rdx_orig, 64))
    rdi_n = LShR(BitVecVal(rdi_orig, 64), 32) ^ (slo ^ BitVecVal(rdi_orig, 64))

    rsi = BitVecVal(0x1337f00dcafebabe, 64) ^ rdi_n
    r8 = LShR(rsi, 3) ^ (rsi << 17)
    rdi3 = BitVecVal(0x2ea07040acdb444c, 64) ^ rdx_n ^ r8
    r8f = z3_splitmix64(rdi3)
    rdi4 = BitVecVal(0x56e57f5f77891a00, 64) ^ (rdx_n << 7)
    rsi2 = LShR(rsi, 5) + rdi4 + r8f
    result = z3_splitmix64(rsi2)

    s = Solver()
    s.add(result == 0xb9229933597558c9)
    if s.check() == sat:
        m = s.model()
        hi, lo = m[shi].as_long(), m[slo].as_long()
        return f"{hi>>32&0xFFFFFFFF:08x}-{hi&0xFFFFFFFF:08x}-" \
               f"{lo>>32&0xFFFFFFFF:08x}-{lo&0xFFFFFFFF:08x}"
    return None

if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else input("Name: ")
    serial = keygen(name)
    print(f"Serial: {serial}" if serial else "No solution found")
```

---

*Libertas per Croack.*
