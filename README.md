Symmetric encryption algorithm


# FCS — Reliability, Statistical, and Cryptanalysis Tests

All tests use a deterministic random number generator.

## 1. Correctness: `decrypt(encrypt(x)) == x`

**Progress:** 100.00%  
✅ **PASS** — Round-trip (key: 1–32 bytes, block: 1–300 bytes): **9,600 / 9,600 cases**

## 2. Avalanche Effect: 1 Input Bit → ~50% of Output Bits

**Average:** 16.82%  
⚠️ **WARN** — Plaintext avalanche: **16.82%** (range: 0.2%–45.3%)

## 3. Key Avalanche Effect: 1 Key Bit → ~50% of Ciphertext Bits

**Average:** 37.48%  
⚠️ **WARN** — Key avalanche: **37.48%**

## 4. Ciphertext Statistics (Zero Plaintext, 1,000 Keys)

### Byte Distribution by High Nibble

| High nibble | Frequency |
|---|---:|
| `0x0_` | 6.27% |
| `0x1_` | 6.25% |
| `0x2_` | 6.25% |
| `0x3_` | 6.25% |
| `0x4_` | 6.25% |
| `0x5_` | 6.26% |
| `0x6_` | 6.23% |
| `0x7_` | 6.23% |
| `0x8_` | 6.24% |
| `0x9_` | 6.25% |
| `0xA_` | 6.25% |
| `0xB_` | 6.25% |
| `0xC_` | 6.25% |
| `0xD_` | 6.24% |
| `0xE_` | 6.25% |
| `0xF_` | 6.27% |

- ✅ **PASS** — Chi-square uniformity: χ² = 265.1 (threshold: 310.5)
- ✅ **PASS** — Shannon entropy: H = 7.99995 bits/byte (ideal: 8)
- ✅ **PASS** — Monobit (0/1 balance): z = -0.343 (threshold: \|z\| < 3)
- ✅ **PASS** — Adjacent-byte correlation: r = -0.00104 (threshold: ±0.00198)

## 5. Uniqueness: Same Plaintext, Different Keys

✅ **PASS** — Ciphertext collisions: **0 out of 20,000**

## 7. Repeated Blocks and Windows (ECB and Keystream-Reuse Indicators)

- ✅ **PASS** — Zero plaintext: repeated 16-byte blocks: 0 (expected: 0)
- ✅ **PASS** — Keystream: repeated 8-byte windows: 0 (expected: 0)
- ✅ **PASS** — 16-byte pattern: repeated blocks (ECB): 0 (expected: 0)
- ✅ **PASS** — Control: ECB-like cipher detected: 65,505 repeats (expected: many)

## 8. Periodicity (Kasiski Test: Matches at Different Shifts)

- ✅ **PASS** — Ciphertext matches across shifts 1–256: maximum 0.450% at shift 223 (threshold: 0.537%)
- ✅ **PASS** — Control: key length 7 detected by shift: maximum 10.385% at shift 7

## 9. Frequency Analysis and Index of Coincidence (IC, Friedman Test)

- ✅ **PASS** — Control: non-uniform plaintext IC = 24.24 × (1/256) (control threshold: >2)
- ✅ **PASS** — Ciphertext IC ≈ 1/256: IC = 1.0006 × (1/256) (threshold: ±5%)
- ✅ **PASS** — Friedman test, periods 1–32: maximum 1.0024 at period 14 (threshold: 1.08)
- ✅ **PASS** — Control: key length 4 detected by IC: maximum 24.25 at period 12 (expected: >2)

## 10. Monoalphabetic Substitution: Same Byte → Different Ciphertext

- ✅ **PASS** — One plaintext byte maps to multiple ciphertext bytes: 256 distinct values out of 256 (expected: ~256)
- ✅ **PASS** — Control: monoalphabetic substitution detected: 1 distinct value (expected: 1)

## 11. Keystream Reuse (Two-Time Pad)

- ✅ **PASS** — `c1 ⊕ c2 ≠ p1 ⊕ p2` (key does not leak): 0.372% matches (expected: 0.39%)
- ✅ **PASS** — Known-plaintext attack: 0.372% matches (expected: 0.39%)
- ✅ **PASS** — Control: repeated XOR key detected: 100.0% matches (expected: ~100%)

## 12. Linear Complexity (Berlekamp–Massey, LFSR Attack)

- ✅ **PASS** — Linear complexity ≈ n/2: L = 2048 (expected: ≈2048, tolerance: ±10)
- ✅ **PASS** — Control: LFSR stream detected: L = 16 (expected: ≤32)

## 13. Performance

**Buffer:** 1 MB × 8 repetitions

| Algorithm | Throughput |
|---|---:|
| FCS | 20.45 MB/s |

How encryption methods are looks like:
|Step|Bits|
|----|----|
|Input|11100010|
|Bits_Rot_L|**10** 1000 **11**|
|Key mask|10100011<br>00010001<br>**10110010**|
|Random swap|10010**101**|
|Add changed key bits|10010101<br>10111000<br>**01001101**|
|+ Random data part|01001101<br>01100010<br>**10101111**|
|Repeat 16 times in loop| |

```Hello world! -> ЩJ╕°w;╬`м▼Х♫```


**Lib usage**
  1. Encrypt: **fcsEncrypt**(char* **data**, char* **key**, int **dataLength**, int **keyLength**)
  2. Decrypt: **fcsDecrypt**(char* **data**, char* **key**, int **dataLength**, int **keyLength**)

[Download library header](https://github.com/xotnet/FCS/releases/latest/download/fcs.h)
