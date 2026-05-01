"""
ECDSA Invariant Reasoning: Checking and Analysis Functions

This module provides functions to reason about whether invariants hold
in actual ECDSA implementations and signatures.

The key distinction here is between:
- Signature Correctness: Can we verify this? YES.
- Key Relation: Can we verify this? YES.
- Nonce Uniqueness: Can we check this? YES, if we have nonce history.
- Nonce Unpredictability: Can we guarantee this? NO, but we can test for weak randomness.
- Knowledge Soundness: Can we prove this? Requires cryptographic assumptions.

Author: David Aduragbemi Adeleye
Email: davidadeleye0026@gmail.com
"""

from ecdsa import NIST256p, SigningKey, VerifyingKey
from ecdsa.util import sigdecode_string
import hashlib


def verify_signature_correctness(vk, message, signature):
    """
    Verify that a signature satisfies the ECDSA verification equation.
    
    This function directly checks Invariant 4 (Signature Correctness).
    
    Why this exists:
    - We want to programmatically verify that a signature is mathematically
      valid according to ECDSA rules.
    - This is VERIFIABLE: we can check every signature against this equation.
    - If a signature doesn't satisfy this, the system is already broken.
    
    Args:
        vk: VerifyingKey object
        message: The message (bytes)
        signature: The signature (bytes)
    
    Returns:
        Boolean: True if signature is valid, False otherwise
    """
    try:
        # The verify method internally checks the ECDSA equation
        vk.verify(signature, message, hashfunc=hashlib.sha256)
        return True
    except:
        return False


def check_key_relation(sk, vk):
    """
    Verify that the public key satisfies X = xG.
    
    This function checks Invariant 3 (Key Relation).
    
    Why this exists:
    - We need to verify that a given verifying key (public key) is actually
      derived from the signing key (private key).
    - This is VERIFIABLE: we can reconstruct X from x and compare.
    - This is typically true by construction, but malicious or buggy code
      might violate it.
    
    Args:
        sk: SigningKey object
        vk: VerifyingKey object
    
    Returns:
        Boolean: True if X == x*G, False otherwise
    """
    # The VerifyingKey computed from a SigningKey should match exactly
    vk_from_sk = sk.get_verifying_key()
    return vk_from_sk.to_string() == vk.to_string()


def check_nonce_uniqueness(nonce_history):
    """
    Check whether all nonces in history are unique.
    
    This function checks Invariant 1 (Nonce Uniqueness).
    
    Why this exists:
    - After the fact, we can verify that no nonce was reused.
    - This is OBSERVABLE: if we maintain a log of (nonce, signature) pairs,
      we can detect reuse immediately.
    - This is a key line of defense: if nonce uniqueness fails, the key is compromised.
    
    Args:
        nonce_history: List of nonces (integers)
    
    Returns:
        Boolean: True if all nonces are unique, False if any repeat
    """
    # If any nonce appears more than once, uniqueness is violated
    return len(nonce_history) == len(set(nonce_history))


def analyze_nonce_randomness(nonces, sample_size=10):
    """
    Perform basic statistical checks on nonces for randomness.
    
    This function attempts to check Invariant 2 (Nonce Unpredictability).
    
    Why this exists:
    - We cannot guarantee unpredictability in general, but we can test for
      obvious failures (sequential nonces, patterns, weak randomness).
    - This is a DEFENSE mechanism, not a proof.
    - If we detect weak patterns, we know the system is at risk.
    
    Why it's limited:
    - We cannot distinguish truly random nonces from cleverly hidden patterns.
    - An attacker could use a PRNG with a hidden seed.
    - This function is a sanity check, not a security proof.
    
    Args:
        nonces: List of nonce integers
        sample_size: How many consecutive nonces to check for patterns
    
    Returns:
        Dictionary with analysis results
    """
    if len(nonces) < sample_size:
        return {"status": "not enough samples", "result": None}
    
    # Check 1: Are nonces strictly increasing? (Bad sign)
    differences = [nonces[i+1] - nonces[i] for i in range(len(nonces) - 1)]
    all_positive = all(d > 0 for d in differences)
    all_equal_diff = len(set(differences)) == 1  # Same spacing = bad
    
    # Check 2: Do we see obvious sequences? (1, 2, 3, ... or similar)
    if all_equal_diff and all_positive:
        return {
            "status": "WEAK",
            "reason": "Nonces are sequential",
            "result": False
        }
    
    # Check 3: Any immediately repeated values? (Worst case)
    for i in range(len(nonces) - 1):
        if nonces[i] == nonces[i + 1]:
            return {
                "status": "BROKEN",
                "reason": "Nonce repeated immediately",
                "result": False
            }
    
    # If we pass these checks, the nonces might be random
    # But this is NOT a proof of randomness
    return {
        "status": "PLAUSIBLE",
        "reason": "No obvious patterns detected",
        "result": True,
        "disclaimer": "This is a weak check. Real randomness requires cryptographic testing."
    }


def explain_invariant_violation(invariant_name):
    """
    Explain what it means if a specific invariant is violated.
    
    This function exists to help reason about security implications.
    Each invariant, when broken, has specific consequences. Understanding
    those consequences is crucial for building secure systems.
    
    Args:
        invariant_name: Name of the invariant
    
    Returns:
        String explanation
    """
    explanations = {
        "Nonce Uniqueness": (
            "CRITICAL FAILURE: If a nonce k is reused, the private key can be "
            "recovered algebraically. Specifically, if two signatures share the same nonce, "
            "the attacker can compute: x = (z₁ - z₂) / (s₁ - s₂) mod n. "
            "This is not a theoretical attack — it is immediate key recovery. "
            "See Project 1 for a concrete demonstration."
        ),
        "Nonce Unpredictability": (
            "CRITICAL FAILURE: If an attacker can predict the nonce k before the signature "
            "is made, they can forge signatures. They choose the message, predict k, compute "
            "r = x-coordinate(k*G), then set s = k⁻¹(z + r*x) mod n. No private key needed."
        ),
        "Key Relation": (
            "THEORETICAL FAILURE: If the public key X does not satisfy X = x*G, then "
            "the security proofs no longer apply. An attacker could use an arbitrary point "
            "as the public key while claiming knowledge of a private key."
        ),
        "Signature Correctness": (
            "COMPLETE SYSTEM FAILURE: If signatures no longer satisfy the verification equation, "
            "the verification algorithm cannot distinguish valid from invalid signatures. "
            "The system is completely broken."
        ),
        "Knowledge Soundness": (
            "FOUNDATIONAL FAILURE: If the ability to produce valid signatures does not imply "
            "knowledge of the private key, then ECDSA has lost its fundamental purpose. "
            "Digital signatures would no longer provide authentication."
        ),
    }
    
    return explanations.get(
        invariant_name,
        f"Unknown invariant: {invariant_name}"
    )


def print_reasoning_analysis():
    """
    Print an analysis of each invariant and how we reason about it.
    
    This function exists to organize my thinking. By laying out:
    - What the invariant is
    - Whether we can verify it (verifiable/observable/assumed)
    - What we do to check it
    - What happens if it breaks
    
    ...I can see the full picture of ECDSA security at a glance.
    """
    print("\n" + "=" * 80)
    print("ECDSA INVARIANT REASONING: HOW WE VERIFY EACH INVARIANT".center(80))
    print("=" * 80 + "\n")
    
    analyses = [
        {
            "name": "Nonce Uniqueness",
            "classification": "Observable",
            "check_method": "Log nonces, verify no repeats after-the-fact",
            "consequence": "Private key recovery via algebra"
        },
        {
            "name": "Nonce Unpredictability",
            "classification": "Assumed",
            "check_method": "Cannot verify; weak statistical tests only",
            "consequence": "Signature forgery without key"
        },
        {
            "name": "Key Relation (X = xG)",
            "classification": "Verifiable",
            "check_method": "Recompute X from x, compare to public key",
            "consequence": "Security proofs collapse"
        },
        {
            "name": "Signature Correctness",
            "classification": "Verifiable",
            "check_method": "Run verification equation on every signature",
            "consequence": "Cannot distinguish valid from forged signatures"
        },
        {
            "name": "Knowledge Soundness",
            "classification": "Assumed",
            "check_method": "Cryptographic proof (requires math assumptions)",
            "consequence": "Signatures no longer guarantee authentication"
        },
    ]
    
    for analysis in analyses:
        print(f"Invariant: {analysis['name']}")
        print(f"  Classification: {analysis['classification']}")
        print(f"  How we check it: {analysis['check_method']}")
        print(f"  If it breaks: {analysis['consequence']}")
        print()
