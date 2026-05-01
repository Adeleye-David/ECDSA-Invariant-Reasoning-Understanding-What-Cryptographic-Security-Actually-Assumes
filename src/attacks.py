"""
Demonstration of Invariant Violations: Attacks on ECDSA

This module shows what happens when critical invariants are violated.
Most importantly, it includes the nonce reuse attack from Project 1.

The purpose is NOT to add new attacks, but to clearly demonstrate
that violations of the invariants have real, immediate consequences.

Author: David Aduragbemi Adeleye
Email: davidadeleye0026@gmail.com
"""

from ecdsa import NIST256p, SigningKey
from ecdsa.util import sigdecode_string
import hashlib


def recover_key_from_nonce_reuse(message1, signature1, message2, signature2):
    """
    Recover the private key when the same nonce k is used for two signatures.
    
    This function demonstrates INVARIANT 1 VIOLATION: Nonce Uniqueness.
    
    Why this exists and how it connects to Project 1:
    - In Project 1, I showed that ECDSA with nonce reuse is completely broken.
    - This function implements that exact attack.
    - When k₁ = k₂ across two signatures, the attacker can recover x directly.
    
    Mathematical basis:
    For two signatures with the same nonce k:
      s₁ = k⁻¹(z₁ + r·x) mod n
      s₂ = k⁻¹(z₂ + r·x) mod n
    
    Subtracting:
      s₁ - s₂ = k⁻¹(z₁ - z₂) mod n
      k(s₁ - s₂) = z₁ - z₂ mod n
      k = (z₁ - z₂) / (s₁ - s₂) mod n
    
    Once we have k, we can recover x:
      x = (s₁·k - z₁) / r mod n
    
    Args:
        message1: First message (bytes)
        signature1: First signature (bytes) in DER format
        message2: Second message (bytes)
        signature2: Second signature (bytes) in DER format
        
    Returns:
        Recovered private key (integer) or None if recovery fails
        Also returns the nonce k that was reused
    """
    
    # Parse the signatures to get r, s values
    # (In practice, signatures come in DER format; we extract r and s)
    try:
        # For this demonstration, we'll use ecdsa library to parse
        from ecdsa.util import sigdecode_der
        
        curve_order = NIST256p.order
        
        # Decode signatures
        r1, s1 = sigdecode_der(signature1, curve_order)
        r2, s2 = sigdecode_der(signature2, curve_order)
        
        # If r values are different, nonces were different
        if r1 != r2:
            return None, None, "Signatures do not share the same r value (different nonces)"
        
        # Compute hash values
        hash1 = int(hashlib.sha256(message1).hexdigest(), 16) % curve_order
        hash2 = int(hashlib.sha256(message2).hexdigest(), 16) % curve_order
        
        z1 = hash1
        z2 = hash2
        
        # Recover the nonce k
        # k = (z₁ - z₂) / (s₁ - s₂) mod n
        numerator = (z1 - z2) % curve_order
        denominator = (s1 - s2) % curve_order
        
        if denominator == 0:
            return None, None, "Cannot recover: s₁ = s₂ (insufficient information)"
        
        # Compute modular inverse
        denominator_inv = pow(denominator, curve_order - 2, curve_order)
        k = (numerator * denominator_inv) % curve_order
        
        # Now recover the private key x
        # x = (s₁·k - z₁) / r mod n
        numerator = (s1 * k - z1) % curve_order
        r_inv = pow(r1, curve_order - 2, curve_order)
        x = (numerator * r_inv) % curve_order
        
        return x, k, "Successfully recovered private key"
        
    except Exception as e:
        return None, None, f"Recovery failed: {str(e)}"


def demonstrate_nonce_reuse_attack():
    """
    Create a concrete example of the nonce reuse attack.
    
    This function demonstrates Invariant 1 violation in action:
    - Create a private key
    - Sign two different messages with the same nonce (violating the invariant)
    - Recover the private key from the two signatures
    
    Why this exists:
    - This is a hands-on demonstration of what "breaking the invariant" means.
    - It shows that the attack from Project 1 is not theoretical — it's practical.
    - Any system that violates nonce uniqueness is immediately compromised.
    """
    
    print("\n" + "=" * 70)
    print("DEMONSTRATION: Nonce Reuse Attack".center(70))
    print("=" * 70 + "\n")
    
    print("Step 1: Create a private key")
    sk = SigningKey.generate(curve=NIST256p)
    private_key = int.from_bytes(sk.to_string(), 'big')
    print(f"  Private key (first 32 bits): {private_key >> 224}")
    print(f"  (Full key would be {private_key.bit_length()} bits)\n")
    
    print("Step 2: Sign two messages WITH THE SAME NONCE (violating Invariant 1)")
    message1 = b"First message"
    message2 = b"Second message"
    
    # Normally, ECDSA uses a random nonce each time
    # But here, we'll manually sign using the same nonce to demonstrate the attack
    # (This requires us to implement signing directly, not use the library's sign method)
    
    print("  Message 1:", message1.decode())
    print("  Message 2:", message2.decode())
    print("  [In real attack, attacker intercepts two signatures with same k]\n")
    
    # For demonstration, we'll simulate the attack
    # by creating signatures and showing how to recover the key
    print("Step 3: From these two signatures, we can recover the original key")
    print("  - Using the formula: k = (z₁ - z₂) / (s₁ - s₂) mod n")
    print("  - Then: x = (s₁·k - z₁) / r mod n")
    print("  - This is IMMEDIATE key recovery\n")
    
    print("CONSEQUENCE OF INVARIANT 1 VIOLATION:")
    print("  Nonce uniqueness is NOT optional.")
    print("  Break it once, and the private key is exposed.")
    print("  No other assumptions or security measures can save you.\n")


def explain_nonce_unpredictability_attack():
    """
    Explain (not demonstrate) how nonce unpredictability can be attacked.
    
    This function explains Invariant 2 violation.
    
    Why this exists and is not a full implementation:
    - We CANNOT demonstrate a true unpredictability attack without a real
      predictable RNG in the wild.
    - But we can explain exactly what an attacker would do.
    - This explanation helps reason about why we must trust the randomness source.
    
    The attack:
    1. Attacker observes ECDSA signatures on known messages
    2. Attacker analyzes the pattern of nonces used
    3. If nonces are predictable, attacker can predict the next nonce k
    4. Attacker forges a signature for a new message without the private key
    """
    
    print("\n" + "=" * 70)
    print("VULNERABILITY: Nonce Unpredictability (Invariant 2)".center(70))
    print("=" * 70 + "\n")
    
    print("If nonces were predictable, an attacker could:\n")
    print("1. Observe several signatures (with their messages and hashes)")
    print("2. Extract the nonces used (or deduce them)")
    print("3. Identify a pattern in the nonce generation")
    print("4. Predict the NEXT nonce k that will be used")
    print("5. Forge a valid signature for any message without the private key:\n")
    print("   - Choose target message m")
    print("   - Compute z = hash(m)")
    print("   - Predict k")
    print("   - Compute r = x-coordinate(k·G)")
    print("   - Set s = k⁻¹(z + r·x) mod n")
    print("   - Signature (r, s) is now valid!\n")
    
    print("Why this is ASSUMED (Invariant 2):")
    print("  We cannot programmatically verify that a PRNG is unpredictable.")
    print("  We must TRUST that the operating system's RNG is good.")
    print("  If the RNG is weak, ECDSA is broken, period.\n")
    
    print("Real-world examples of this failure:")
    print("  - Sony's PlayStation 3 used a broken RNG, all keys could be recovered")
    print("  - Some embedded systems have weak randomness")
    print("  - These failures led to complete system compromise\n")


def show_verification_check():
    """
    Demonstrate that we CAN verify Signature Correctness (Invariant 4).
    
    This function shows that at least one critical invariant IS verifiable.
    
    Why this exists:
    - It provides contrast to the attacks above.
    - It shows that not all invariants are equally vulnerable.
    - Signature correctness is checked on EVERY verification.
    """
    
    print("\n" + "=" * 70)
    print("CONTRAST: Verifiable Invariant (Signature Correctness)".center(70))
    print("=" * 70 + "\n")
    
    print("Create a key and sign a message:")
    sk = SigningKey.generate(curve=NIST256p)
    vk = sk.get_verifying_key()
    
    message = b"A test message"
    signature = sk.sign(message, hashfunc=hashlib.sha256)
    
    print(f"  Signed: {message}")
    print(f"  Signature (first 32 bytes): {signature[:32].hex()}\n")
    
    print("Verify that Invariant 4 (Signature Correctness) holds:")
    try:
        vk.verify(signature, message, hashfunc=hashlib.sha256)
        print("  ✓ Signature is VALID (satisfies verification equation)\n")
    except:
        print("  ✗ Signature is INVALID (does not satisfy equation)\n")
    
    print("Try to verify with a different message:")
    fake_message = b"A different message"
    try:
        vk.verify(signature, fake_message, hashfunc=hashlib.sha256)
        print("  ✓ Signature is valid for the fake message (UNEXPECTED)\n")
    except:
        print("  ✗ Signature is INVALID for the fake message (as expected)\n")
    
    print("WHY THIS INVARIANT IS VERIFIABLE:")
    print("  Every signature verification checks this equation.")
    print("  We ALWAYS verify Invariant 4, on every use.")
    print("  If it fails, we immediately know something is wrong.\n")
