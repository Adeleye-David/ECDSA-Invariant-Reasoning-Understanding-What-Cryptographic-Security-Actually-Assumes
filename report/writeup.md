# Structured Research: ECDSA Invariant Reasoning

**Author:** David Aduragbemi Adeleye  
**Email:** davidadeleye0026@gmail.com  
**Date:** May 2026  

---

## Executive Summary

This project examines five critical invariants that ECDSA security depends on. Through systematic analysis, I classify these invariants into three categories: **Verifiable** (checkable every time), **Observable** (detectable after-the-fact), and **Assumed** (must be trusted).

The key insight: **Security is not about perfection. It's about knowing precisely what you're assuming and reasoning about the consequences when assumptions break.**

This is the third in a three-project research progression:
- **Project 1** (Attack): Showed that one broken assumption (nonce reuse) destroys ECDSA
- **Project 2** (Proof): Showed how to prove properties of secrets without revealing them
- **Project 3** (Reasoning): Systematically examines all assumptions and how to reason about them

---

## Motivation

After completing Projects 1 and 2, I was left with a question: **What makes the difference between a secure system and a broken one?**

In Project 1, nonce reuse was all it took. One violation. Complete collapse.  
In Project 2, I proved knowledge of a secret, but that didn't prove anything about how it was used.

These experiences taught me that cryptographic security isn't about having perfect math. It's about having assumptions that:
1. Are explicitly named
2. Are carefully engineered
3. Have consequences we understand

This project formalizes that understanding.

---

## The Five ECDSA Invariants

### 1. Nonce Uniqueness (Observable)
Every signature must use a different random nonce k. If two signatures share the same nonce, the private key can be recovered directly.

**Classification: Observable**  
We cannot verify this in real-time without access to all nonces. But we can detect violations if we log and audit them.

### 2. Nonce Unpredictability (Assumed)
The nonce k must not be predictable by an attacker. If attackers can predict k in advance, they can forge signatures without knowing the private key.

**Classification: Assumed**  
We cannot verify this programmatically. We trust the randomness source (OS RNG, hardware RNG) and hope for the best.

### 3. Key Relation: X = xG (Verifiable)
The public key must be derived from the private key via elliptic curve scalar multiplication. This relationship is fundamental to ECDSA.

**Classification: Verifiable**  
We can check this by recomputing x·G and comparing to the stored X. We should verify this on key import.

### 4. Signature Correctness (Verifiable)
Every valid signature must satisfy the ECDSA verification equation. This is the core of ECDSA verification.

**Classification: Verifiable**  
Every ECDSA library checks this automatically. Violations mean forgeries.

### 5. Knowledge Soundness (Assumed)
If someone can produce valid signatures, they must know (or be able to compute) the private key. This is the security guarantee that makes ECDSA meaningful for authentication.

**Classification: Assumed**  
This is based on cryptographic proofs assuming the discrete logarithm problem is hard. We cannot verify it programmatically, only through mathematical argument.

---

## The Three-Category Classification

| Category | Definition | Examples | What to do |
|----------|-----------|----------|-----------|
| **Verifiable** | Checkable cryptographically every time | Key Relation, Signature Correctness | Always check; fail fast if violated |
| **Observable** | Detectable after-the-fact with logging | Nonce Uniqueness | Log and audit; detect violations retroactively |
| **Assumed** | Cannot verify; must trust | Nonce Unpredictability, Knowledge Soundness | Use best practices; monitor for breakthroughs |

---

## Connection to Project 1: The Nonce Reuse Attack

Project 1 demonstrated what happens when Invariant 1 (Nonce Uniqueness) is violated:

**Setup:**
- Private key: x (secret)
- Two signatures with the same nonce k:
  - Signature 1: (r, s₁) on message z₁
  - Signature 2: (r, s₂) on message z₂

**Attack:**
```
From s₁ = k⁻¹(z₁ + r·x) and s₂ = k⁻¹(z₂ + r·x):
k = (z₁ - z₂)/(s₁ - s₂) mod n  [recover the nonce]
x = (s₁·k - z₁)/r mod n         [recover the private key]
```

**Consequence:**  
Complete private key compromise in one step. This is why nonce uniqueness is critical.

---

## Reasoning Framework

For any cryptographic system, ask:

1. **What invariants does it depend on?**
   - List them explicitly

2. **Which invariants are verifiable?**
   - Check them automatically
   - Fail if violated

3. **Which invariants are observable?**
   - Log and monitor them
   - Audit them periodically
   - Alert on violations

4. **Which invariants are assumed?**
   - Document the assumptions
   - Use well-vetted implementations
   - Monitor for breakthroughs

5. **What happens if an invariant breaks?**
   - Understand the worst case
   - Design defenses

This framework applies to any cryptographic system, not just ECDSA.

---

## Practical Implications

### For Developers
When building systems that use ECDSA:

1. **Verify the verifiable:**
   - Check Key Relation (X = xG) on key import
   - Always verify Signature Correctness (ECDSA verification)

2. **Observable the observable:**
   - Log nonce usage if your system generates signatures
   - Detect reuse

3. **Trust the assumed:**
   - Use a cryptographic library (don't implement from scratch)
   - Trust OS randomness or use RFC 6979
   - Update libraries for security patches

### For Auditors
When evaluating cryptographic systems:

1. **Ask which invariants are checked**
2. **Ask which invariants are logged**
3. **Ask which invariants are being assumed**
4. **Ask what happens if each assumption breaks**

This turns audit questions from vague ("Is it secure?") to specific ("Are we verifying nonce uniqueness?").

### For Researchers
This framework enables formal reasoning about cryptographic assumptions:

1. **Identify new assumptions** (What did we miss?)
2. **Reclassify assumptions** (Can we turn assumed → observable or observable → verifiable?)
3. **Engineer defenses** (How can we prevent violations?)

---

## Key Insights

### Insight 1: Most Critical ≠ Most Verifiable
Nonce Uniqueness is the most critical invariant. But it's observable, not verifiable. We can't check it in real time for arbitrary implementations. This mismatch is uncomfortable but real.

### Insight 2: Engineering Solves What Verification Can't
RFC 6979 (deterministic ECDSA) doesn't make nonces more "verifiable." It solves the problem differently: by making nonce uniqueness a consequence of the algorithm itself, not an external assumption.

### Insight 3: Assumed Invariants are Where Real Attacks Happen
Historical breaks:
- **Sony PS3**: Nonce unpredictability failed (weak randomness)
- **Android (2013)**: Nonce unpredictability failed (reused nonces)
- **Debian OpenSSL (2008)**: Nonce unpredictability failed (reduced entropy)

None of these were caught by verifying signatures. They were discovered through system compromise.

### Insight 4: Security is About Naming Assumptions
The goal is not to eliminate assumptions (impossible). The goal is to:
1. Name them explicitly
2. Understand their consequences
3. Engineer systems to either verify them or prevent their violation

---

## Conclusion

ECDSA is secure not because it's perfect, but because:
1. Some invariants can be verified (we do so automatically)
2. Some invariants can be observed (we can audit them)
3. Some invariants must be assumed (we trust carefully-engineered systems)

When all five invariants hold, ECDSA provides strong security guarantees. When even one breaks (especially nonce uniqueness), the system fails catastrophically.

The real insight is this: **Cryptographic security is not a yes/no property. It's a set of specific guarantees, each with different verification properties.**

Reasoning about these invariants—understanding which we can check, which we can detect, and which we must assume—is the foundation of professional cryptographic thinking.

---

## Further Work

1. **Extend to other cryptosystems:** Apply this framework to RSA, lattice cryptography, post-quantum algorithms
2. **Formal verification:** Can we use proof assistants (Coq, Isabelle) to verify some of these invariants formally?
3. **Hardware integration:** How do we reason about invariants when cryptography runs on hardware with side channels?
4. **Quantum implications:** How do these invariants change with quantum computers?

This project is not the end of the analysis. It's a framework for conducting it.
