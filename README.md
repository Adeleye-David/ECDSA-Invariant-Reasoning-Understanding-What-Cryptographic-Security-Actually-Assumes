# ECDSA Invariant Reasoning: A Journey Through Cryptographic Assumptions

**Author:** David Aduragbemi Adeleye  
**Email:** davidadeleye0026@gmail.com

## The Story So Far

I started this research with a simple question: *What makes cryptographic systems actually secure?*

In **Project 1**, I took that question literally. I broke ECDSA by exploiting a single mistake — nonce reuse. I watched as two signatures signed with the same random number `k` immediately revealed the private key. That was shocking. Not because ECDSA is weak, but because *one violation of one assumption* destroyed everything.

In **Project 2**, I proved knowledge. Using Schnorr's zero-knowledge proof, I could convince someone I knew a secret `x` such that `X = xG`, without revealing `x` itself. The proof was sound mathematically, but it raised a new question: *proving that I know something isn't the same as proving I'm using it correctly.*

Both projects taught me that security isn't magic. It rests on a foundation of **invariants** — things that must always be true. Break one, and the system fails.

This project asks: *What are those invariants? Which ones are real? Which ones can we verify? Which ones must we just... assume?*

## What This Project Does

This is not a new cryptographic scheme. It's not adding complexity.

This is **careful reasoning about assumptions**.

I've done three things:

1. **Identified the critical ECDSA invariants** — the five things that absolutely must hold for security
2. **Classified them** — which can be verified, which must be trusted
3. **Demonstrated what happens when they break** — using the attack from Project 1 as a concrete example

## The Five Invariants

### 1. Nonce Uniqueness
Every signature must use a different random number `k`.

Why? Because if two signatures use the same nonce, the private key can be recovered via: `x = (z₁ - z₂)/(s₁ - s₂) mod n`. This is exactly what I showed in Project 1.

This is **observable** — we can detect it if we maintain a log of nonces, but we cannot verify it in real-time for arbitrary implementations.

### 2. Nonce Unpredictability
The nonce `k` must not be predictable before the signature is made.

Why? Because if an attacker can predict `k`, they can forge signatures without the private key.

This is **assumed** — we cannot verify it programmatically. We must trust the randomness source.

### 3. Key Relation: X = xG
The public key must satisfy `X = x·G`.

Why? This relationship is fundamental to all ECDSA security proofs.

This is **verifiable** — we can check it by recomputing `x·G` and comparing.

### 4. Signature Correctness
Every valid signature satisfies the ECDSA verification equation.

Why? The verification algorithm depends on this equation holding.

This is **verifiable** — we check it every time we verify a signature.

### 5. Knowledge Soundness
If someone can produce valid signatures, they must know (or be able to compute) the private key.

Why? Otherwise digital signatures provide no authentication guarantee.

This is **assumed** — it's proven under cryptographic assumptions, but requires trust in the mathematics.

## Three Categories of Invariants

Through building this project, I realized that invariants fall into three precise categories:

**Verifiable**: Cryptographically checkable every time (Key Relation, Signature Correctness)
- These are always checked. If they fail, we know immediately.

**Observable**: Detectable after-the-fact if we have information (Nonce Uniqueness)
- We can detect violations if we maintain logs or have access to internal state.
- But we cannot verify them in real-time for arbitrary systems.

**Assumed**: Cannot be programmatically verified (Nonce Unpredictability, Knowledge Soundness)
- We must trust external sources (RNG quality, mathematical assumptions).
- Violations of these invariants can go completely undetected.

This distinction matters because it shapes how we reason about security. Verifiable invariants give us confidence; assumed invariants require careful engineering and trust.

## Reading This Project

Start with `docs/invariants.md` for formal definitions.

Then look at `src/invariants.py` to see how they're encoded.

The `src/reasoning.py` file shows how to check whether invariants hold.

The `src/attacks.py` file demonstrates the consequences of violations.

Finally, `experiments/demo.py` runs concrete examples.

## The Insight

What I learned through all three projects is this:

**Security is not about perfection. It's about knowing what you're assuming.**

When we say "ECDSA is secure," we're really saying: "ECDSA is secure *if* the nonce is truly random, *if* the private key is truly secret, *if* we use it correctly."

The moment we name those assumptions and examine them closely, we can reason about what happens when they're violated.

That's what this project does.

## Connections Across Three Projects

This research forms a progression:

**Project 1** (Attack): I broke ECDSA by violating nonce uniqueness. This taught me that one broken assumption destroys everything.

**Project 2** (Proof): I proved knowledge of a secret. This taught me that proofs are only as strong as their assumptions.

**Project 3** (Reasoning): I examined all the assumptions systematically. This taught me that security is about knowing precisely what you're assuming.

The real insight is that cryptographic security is not about mathematical perfection. It's about naming assumptions and understanding their consequences.
