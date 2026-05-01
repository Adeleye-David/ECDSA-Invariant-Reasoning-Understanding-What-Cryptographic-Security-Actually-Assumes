"""
ECDSA Invariant Definitions (Code Level)

This module defines the five critical ECDSA invariants programmatically.
Each invariant is represented as a class with metadata about whether it
can be enforced and what happens if it breaks.

The invariants are:
1. Nonce Uniqueness - every signature must use a different k
2. Nonce Unpredictability - k must not be predictable by an attacker  
3. Key Relation - public key must satisfy X = xG
4. Signature Correctness - signatures must satisfy verification equation
5. Knowledge Soundness - ability to sign implies knowledge of key

Author: David Aduragbemi Adeleye
Email: davidadeleye0026@gmail.com
"""


class Invariant:
    """
    Base class for representing an ECDSA invariant.
    
    This exists because I want to organize my thinking about what
    assumptions ECDSA relies on. By structuring them as classes,
    I can clearly distinguish between:
    - what the invariant IS (definition)
    - whether we can CHECK it (verifiable/observable/assumed)
    - what happens if it BREAKS (consequence)
    """
    
    def __init__(self, name, description, classification, consequence):
        """
        Args:
            name: Short name of the invariant
            description: Formal definition
            classification: One of 'verifiable', 'observable', or 'assumed'
                - Verifiable: Can be cryptographically checked every time
                - Observable: Can be detected if we have sufficient information
                - Assumed: Cannot be programmatically verified
            consequence: What happens if this breaks
        """
        self.name = name
        self.description = description
        self.classification = classification
        self.consequence = consequence
        
        # Validate classification
        valid = ['verifiable', 'observable', 'assumed']
        if classification not in valid:
            raise ValueError(f"classification must be one of {valid}")
    
    def __repr__(self):
        return f"<Invariant: {self.name} [{self.classification.upper()}]>"


# Invariant 1: Nonce Uniqueness
# 
# I realized early on (through Project 1) that this is THE critical invariant.
# Break it, and ECDSA completely fails. This drove home the importance of
# thinking carefully about what we're assuming.
#
# Important: This is OBSERVABLE, not verifiable. We can only detect nonce
# reuse if we maintain a log of all nonces used. In practice, we cannot
# retroactively verify this for arbitrary implementations.

NONCE_UNIQUENESS = Invariant(
    name="Nonce Uniqueness",
    description=(
        "For a fixed private key x, every ECDSA signature must use "
        "a unique random nonce k. Formally: ∀i ≠ j: k_i ≠ k_j"
    ),
    classification='observable',
    consequence=(
        "If nonce k repeats across two signatures with the same key, "
        "the private key can be recovered via: x = (z₁ - z₂)/(s₁ - s₂) mod n. "
        "This is exactly what happened in Project 1."
    )
)


# Invariant 2: Nonce Unpredictability
#
# This is different from uniqueness. You could have unique nonces that are
# still predictable (e.g., k = 1, 2, 3, 4, ...). An attacker who can predict
# nonces can forge signatures without knowing the private key. This is why
# cryptographic randomness is non-negotiable.

NONCE_UNPREDICTABILITY = Invariant(
    name="Nonce Unpredictability",
    description=(
        "The random nonce k used in ECDSA must not be predictable or "
        "computable by an attacker before the signature is generated. "
        "Formally: attacker cannot compute k with probability better than 1/n."
    ),
    classification='assumed',
    consequence=(
        "If an attacker can predict k before signing, they can forge signatures "
        "by computing r = x-coord(k*G), then setting s = k^(-1)*(z + r*x) mod n. "
        "No knowledge of the private key is needed."
    )
)


# Invariant 3: Key Relation
#
# This is the foundation of ECDSA. It's saying that the public key must
# actually be derived from the private key via elliptic curve scalar
# multiplication. This can be verified, but we have to trust the person
# who generated the key did it correctly.

KEY_RELATION = Invariant(
    name="Key Relation (X = xG)",
    description=(
        "The public key X must be the elliptic curve point equal to "
        "x*G, where x is the private key and G is the generator. "
        "Formally: X = x·G."
    ),
    classification='verifiable',
    consequence=(
        "If this relation fails to hold, the security proofs collapse. "
        "An attacker could potentially use an unrelated point as the public key "
        "while claiming knowledge of a private key."
    )
)


# Invariant 4: Signature Correctness
#
# This is the mathematical core of ECDSA verification. Every valid signature
# must satisfy this equation. We check this equation every time we verify,
# so in principle we can detect violations immediately.

SIGNATURE_CORRECTNESS = Invariant(
    name="Signature Correctness",
    description=(
        "Every signature (r, s) generated by ECDSA must satisfy: "
        "r = x-coordinate(w*G + u*X) mod n, where "
        "w = z*s^(-1) mod n and u = r*s^(-1) mod n."
    ),
    classification='verifiable',
    consequence=(
        "If signatures do not satisfy this equation, the verification algorithm "
        "cannot distinguish between valid signatures and forgeries. The system is broken."
    )
)


# Invariant 5: Knowledge Soundness
#
# This is subtle. It says: if you can create many valid signatures, you must
# know (or be able to compute) the private key. This comes from cryptographic
# proofs, but it relies on assumptions about the underlying mathematics.
#
# Initially I thought this was just "obvious," but the more I think about it,
# the more I realize it requires careful mathematical justification.

KNOWLEDGE_SOUNDNESS = Invariant(
    name="Knowledge Soundness",
    description=(
        "If an entity can produce valid signatures for multiple messages "
        "under the same public key with non-negligible probability, they must "
        "possess (or be able to compute) the private key."
    ),
    classification='assumed',
    consequence=(
        "If this invariant fails, ECDSA loses its fundamental security guarantee. "
        "Non-key-holders could create valid signatures, and digital signatures "
        "provide no actual authentication."
    )
)


# Collection of all invariants
ALL_INVARIANTS = [
    NONCE_UNIQUENESS,
    NONCE_UNPREDICTABILITY,
    KEY_RELATION,
    SIGNATURE_CORRECTNESS,
    KNOWLEDGE_SOUNDNESS,
]


def get_invariants_by_classification(classification: str):
    """
    Retrieve invariants filtered by their classification.
    
    This function exists because I want to emphasize the distinction
    between what we can verify (verifiable), what we can detect 
    after-the-fact (observable), and what we must assume (assumed).
    This distinction is crucial for reasoning about security.
    
    Args:
        classification: One of 'verifiable', 'observable', or 'assumed'
    
    Returns:
        List of Invariant objects matching the classification.
    """
    valid = ['verifiable', 'observable', 'assumed']
    if classification not in valid:
        raise ValueError(f"classification must be one of {valid}")
    
    return [inv for inv in ALL_INVARIANTS if inv.classification == classification]


def print_invariant_summary():
    """
    Print a human-readable summary of all invariants and their classification.
    
    I included this function because looking at a structured summary
    makes the classification clearer. It's easier to reason about the
    five invariants when you see them side by side, organized by whether
    they're verifiable, observable, or assumed.
    """
    print("\n" + "=" * 70)
    print("ECDSA INVARIANTS SUMMARY".center(70))
    print("=" * 70 + "\n")
    
    verifiable = get_invariants_by_classification('verifiable')
    observable = get_invariants_by_classification('observable')
    assumed = get_invariants_by_classification('assumed')
    
    print(f"VERIFIABLE ({len(verifiable)}):")
    print("Can be cryptographically checked every time")
    print("-" * 70)
    for inv in verifiable:
        print(f"\n• {inv.name}")
        print(f"  {inv.description}")
    
    print(f"\n\nOBSERVABLE ({len(observable)}):")
    print("Can be detected after-the-fact if we have sufficient information")
    print("-" * 70)
    for inv in observable:
        print(f"\n• {inv.name}")
        print(f"  {inv.description}")
    
    print(f"\n\nASSUMED ({len(assumed)}):")
    print("Cannot be programmatically verified; must be trusted")
    print("-" * 70)
    for inv in assumed:
        print(f"\n• {inv.name}")
        print(f"  {inv.description}")
    
    print("\n" + "=" * 70 + "\n")
