# Invariant Categories: Verifiable, Observable, Assumed

**Author:** David Aduragbemi Adeleye  
**Email:** davidadeleye0026@gmail.com

This document explains the three categories of ECDSA invariants and why this distinction matters for security reasoning.

---

## Why These Categories Matter

When I built Project 1 (the nonce reuse attack), I broke ECDSA by violating one invariant. That taught me something crucial: **not all assumptions are equal.**

Some assumptions we can check every time. Some we can only detect after the fact. Some we must simply trust. Understanding which is which completely changes how we think about security.

---

## Category 1: VERIFIABLE

**Definition:**  
Invariants that can be cryptographically verified every single time they're needed. We can programmatically check whether they hold.

**What this means:**
- We have an algorithm that definitively answers "yes" or "no"
- The check is fast and practical
- Violations are caught immediately

**Important caveat:**  
Verifiable doesn't mean the invariant is automatically true. It means we can *test* whether it's true. Someone must still implement the check.

### Verifiable Invariants

#### Invariant 3: Key Relation (X = xG)

**Why it's verifiable:**
```
We can verify this by recomputing x·G and comparing it to X.
If they match → relation holds ✓
If they don't → violation detected ✗
```

**The check:**
```
vk_computed = sk.get_verifying_key()
vk_actual = stored_public_key
If vk_computed == vk_actual → Invariant holds
```

**When we should check this:**
- When importing a public key (before trusting it)
- When deriving a public key from a private key
- During key audits or system validation

**Real-world example:**  
At first, I assumed all public keys were correctly derived. But what if someone generates a keypair in buggy code? What if there's a hardware fault? Being able to verify the relation is your safety net.

---

#### Invariant 4: Signature Correctness

**Why it's verifiable:**
```
The ECDSA verification equation is deterministic:
r = x-coordinate(w·G + u·X) mod n

We compute both sides and compare.
If they match → signature is valid ✓
If they don't → signature is invalid or forged ✗
```

**The check:**
```
Every ECDSA verification algorithm does exactly this.
If the equation holds, the signature is valid.
```

**When we should check this:**
- Every time a signature is used (this is standard practice)
- When validating historical signatures
- Before trusting a signature in any security-critical operation

**Real-world example:**  
This is the one invariant we're already checking. Every crypto library verifies this. It's the only line of defense against forgery, which is why it's so important.

---

## Category 2: OBSERVABLE

**Definition:**  
Invariants that cannot be checked in real-time, but CAN be detected after-the-fact if we maintain sufficient information (like a log or audit trail).

**What this means:**
- We cannot verify the invariant before using a signature
- But we can audit whether it was violated after signatures are created
- This enables post-hoc security analysis

**Important limitation:**  
Observable invariants require infrastructure to support them. You must:
- Keep detailed logs (storage cost)
- Have authority to inspect internals (access/audit rights)
- Correlate information across time

Without this infrastructure, observable invariants are practically unverifiable.

### Observable Invariants

#### Invariant 1: Nonce Uniqueness

**Why it's observable (not verifiable):**
```
We cannot know in advance whether a future signature will reuse a nonce.
But we CAN detect reuse if we log all nonces:

If nonce_history.contains(k) → Reuse detected ✓
Otherwise → Likely unique (so far)
```

**The catch:**
```
1. We need ACCESS to the nonces themselves
2. Most ECDSA implementations never expose nonces
3. If the implementation is closed-source, we can't even see them
```

**When we might check this:**
- Internal audits of cryptographic implementations
- When designing systems that control their own signing (like hardware wallets)
- In formal security reviews with source code access

**Real-world example:**  
This is exactly what happened in Project 1. If the nonce reuse had been logged and checked, the vulnerability would have been caught immediately. But in practice:
- The attacker intercepts two signatures
- Without access to internal nonces, the attack is invisible
- Only by recovering the key can we retroactively prove the nonces were reused

**My realization:**  
Nonce uniqueness is the MOST CRITICAL invariant, but it's the hardest to verify. This mismatch is uncomfortable, and it's why RFC 6979 exists (deterministic nonces that guarantee uniqueness by construction).

---

## Category 3: ASSUMED

**Definition:**  
Invariants that cannot be verified or observed programmatically. We must trust that they hold based on:
- Mathematical proofs
- Engineering practices
- Properties of external systems

**What this means:**
- No algorithm can definitively check whether the invariant holds
- Violations might never be detected
- We rely on careful design and external guarantees

**Important reality:**  
Assumed invariants are where security breaks in practice. Why? Because there's no feedback loop. A violation goes completely undetected until someone (like an attacker) exploits it.

### Assumed Invariants

#### Invariant 2: Nonce Unpredictability

**Why it's assumed (not observable):**
```
We cannot test whether an attacker can predict nonces.
We can only trust the randomness source:

"The OS random number generator is cryptographically secure."
"The hardware RNG is properly seeded."
"The entropy pool has enough uncertainty."

These are assertions, not verifiable facts.
```

**The consequence:**
```
If the randomness is weak:
- Nonces become predictable
- Signatures become forgeable
- We have NO WAY to detect this until exploited
```

**Real-world examples that broke this assumption:**
- **Sony PS3**: Used weak randomness, leading to complete system compromise
- **Android generation bug (2013)**: Reused nonce values, exposing private keys
- **Debian OpenSSL (2008)**: Reduced entropy in random pool

All of these violated Nonce Unpredictability. None were caught in advance.

**My understanding:**  
This is the most frightening category. We cannot check it. We can only trust. The best we can do is:
1. Use well-vetted cryptography libraries
2. Rely on the OS randomness source (which is maintained by experts)
3. Use deterministic nonce generation (RFC 6979) to avoid randomness entirely

---

#### Invariant 5: Knowledge Soundness

**Why it's assumed (not observable):**
```
The claim is: "If someone can forge valid signatures, they must know the private key."

We cannot test whether this is actually true:
- We would need to prove that NO OTHER WAY exists to forge signatures
- This requires a security proof under cryptographic assumptions
- These proofs are mathematical, not executable

So we must assume this based on the mathematical arguments.
```

**The assumption:**
```
We assume that:
1. The discrete logarithm problem is hard (no fast algorithm exists)
2. ECDSA's security proof is correct
3. The elliptic curve implementation is free of bugs
```

**If any assumption breaks:**
```
Knowledge Soundness fails → Digital signatures lose meaning
```

**Real-world implications:**  
If a practical algorithm for breaking discrete logarithms is discovered (e.g., quantum computers), this entire category of cryptography becomes worthless. But there's nothing we can *check* to detect this — we find out when attacks appear.

**My thinking:**  
This invariant represents the mathematical foundation. It's as solid as our best understanding of mathematics allows. But it's still an assumption.

---

## The Classification in Practice

Here's how the categories play out in real security:

| Invariant | Category | What we do |
|-----------|----------|-----------|
| Key Relation | Verifiable | Check on key import; audit before deployment |
| Signature Correctness | Verifiable | Check automatically on every verification |
| Nonce Uniqueness | Observable | Log nonces internally; audit if breach suspected |
| Nonce Unpredictability | Assumed | Trust OS RNG or use RFC 6979 |
| Knowledge Soundness | Assumed | Trust mathematical proofs; monitor for breakthroughs |

---

## Key Insight

**For each invariant, we should ask:**

1. Can we verify it? → If yes, always do.
2. Can we detect violations? → If yes, implement logging/auditing.
3. Must we assume it? → If yes, document the assumption and monitor for failures.

This is the foundation of *reasonable cryptographic reasoning*: understanding exactly what we're trusting and why.
