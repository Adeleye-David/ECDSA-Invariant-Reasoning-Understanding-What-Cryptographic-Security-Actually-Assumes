# Reflections on Cryptographic Invariants

**Author:** David Aduragbemi Adeleye  
**Email:** davidadeleye0026@gmail.com

## What Changed

When I started Project 1 (the nonce reuse attack), I thought ECDSA's security was about mathematical elegance. The signatures are beautiful, the verification is clever, and it all seemed to work.

Then I broke it. With just one repeated nonce, everything fell apart. That taught me something: *elegance is not security. Correctness is*.

In Project 2 (Schnorr zero-knowledge), I thought I had reached deeper understanding. I could prove that I knew a secret without revealing it. The logic was sound. But when I finished, I realized: *proving knowledge of a secret isn't the same as proving I'm using it correctly.*

This third project forced me to admit something I had been avoiding: **there are assumptions we cannot avoid or verify programmatically.**

## The Insight That Shifted Everything

Initially, I wanted to classify invariants as "proven" vs "not proven." But that's not the right distinction.

The real distinction is:

- **Structural invariants**: Part of the system design, verifiable
- **Behavioral invariants**: Depend on implementation and usage, may be verifiable after-the-fact
- **Assumed invariants**: Require trust in sources we can't directly verify (randomness, mathematics)

Once I made this distinction, everything else fell into place.

## The Most Surprising Discovery

I expected Nonce Unpredictability to be the weakest link. After all, it depends on randomness, and randomness is hard to get right.

But here's what surprised me: **Nonce Unpredictability cannot be verified at all**, yet we build the entire security of ECDSA on it.

We don't check randomness. We assume it. We cross our fingers and hope the operating system got it right. And historically, when systems got randomness wrong (Sony's PS3, for example), the consequences were catastrophic.

This made me realize: **the most dangerous assumptions are the ones we're not even aware we're making.**

## How the Three Projects Connect

**Project 1** (Attack): I learned that breaking one assumption breaks everything
**Project 2** (Proof): I learned that we can prove things, but only within a formal system
**Project 3** (Reasoning): I learned that security is about naming assumptions and understanding their consequences

These three projects form a complete circle:
- Break it → Understand what matters
- Prove it → Understand what we can be certain of
- Reason about it → Understand what we must accept

## The Core Realization

There's a tension in cryptography that I didn't fully appreciate until now:

**We build systems that rely on unverifiable assumptions, yet we stake our security on them.**

This isn't a flaw. It's fundamental. The math requires it.

What we can do is:
1. Name the assumptions clearly
2. Understand what happens if they fail
3. Design fallback strategies when possible
4. Accept that some guarantees rest on trust

## What I Would Do Differently

If I were to continue this research, I would ask:

**What happens if we relax the assumptions?**

For example:
- What if nonces are merely "hard to predict" instead of "unpredictable"?
- What if the random number generator has a small bias?
- What if the private key is slightly leaked?

There's an entire field of research (threshold signatures, secret sharing, multiparty computation) that addresses these questions.

But that's another journey.

## Final Thought

Security feels like certainty, but it's really probability and trust.

When I say "ECDSA is secure," I mean: "Given these assumptions, and no computational shortcuts to break them, ECDSA is secure."

That's different from saying: "ECDSA is secure, period."

Understanding that difference — and being able to articulate exactly what we're assuming — is what made all three projects worthwhile.
