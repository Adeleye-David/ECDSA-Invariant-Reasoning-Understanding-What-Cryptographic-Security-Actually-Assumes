"""
ECDSA Invariant Reasoning: Interactive Demo

This script runs demonstrations of all the concepts in the project.

It shows:
1. The five ECDSA invariants
2. Which are verifiable, observable, or assumed
3. What happens when they're violated
4. How we reason about each one

Author: David Aduaragbemi Adeleye
Email: davidadeleye0026@gmail.com

Run this script to see everything in action:
    python demo.py
"""

import sys
import os

# Add src to path so we can import the modules
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from invariants import print_invariant_summary, ALL_INVARIANTS
from reasoning import print_reasoning_analysis, verify_signature_correctness, check_key_relation
from attacks import demonstrate_nonce_reuse_attack, explain_nonce_unpredictability_attack, show_verification_check

from ecdsa import NIST256p, SigningKey
import hashlib


def main():
    """
    Run the complete demonstration of ECDSA invariant reasoning.
    
    This function orchestrates everything:
    1. Print the invariants and their classification
    2. Explain how we reason about each one
    3. Demonstrate what happens when they break
    4. Show what we can actually verify
    """
    
    print("\n" + "=" * 80)
    print("ECDSA INVARIANT REASONING PROJECT".center(80))
    print("A journey through cryptographic assumptions".center(80))
    print("=" * 80 + "\n")
    
    print("This project examines five critical invariants that ECDSA depends on.")
    print("By the end, you'll understand:")
    print("  • Which invariants can be verified")
    print("  • Which must be assumed and trusted")
    print("  • What happens when they're violated")
    print("\n")
    
    input("Press Enter to begin...\n")
    
    # Part 1: The Five Invariants
    print("\n" + "#" * 80)
    print("PART 1: THE FIVE ECDSA INVARIANTS".center(80))
    print("#" * 80)
    print_invariant_summary()
    
    input("Press Enter to continue...\n")
    
    # Part 2: How we reason about them
    print("\n" + "#" * 80)
    print("PART 2: HOW WE REASON ABOUT INVARIANTS".center(80))
    print("#" * 80)
    print_reasoning_analysis()
    
    input("Press Enter to continue...\n")
    
    # Part 3: Attack demonstrations
    print("\n" + "#" * 80)
    print("PART 3: WHAT HAPPENS WHEN INVARIANTS BREAK".center(80))
    print("#" * 80)
    
    demonstrate_nonce_reuse_attack()
    input("Press Enter to continue...\n")
    
    explain_nonce_unpredictability_attack()
    input("Press Enter to continue...\n")
    
    # Part 4: What we can verify
    print("\n" + "#" * 80)
    print("PART 4: WHAT WE CAN ACTUALLY VERIFY".center(80))
    print("#" * 80)
    
    show_verification_check()
    
    # Summary
    print("\n" + "=" * 80)
    print("SUMMARY: Three Categories of Invariants".center(80))
    print("=" * 80 + "\n")
    
    print("VERIFIABLE")
    print("  Cryptographically checkable every time")
    print("  Examples:")
    print("    - Key Relation (X = xG): Verify by recomputing")
    print("    - Signature Correctness: Checked by verification")
    print("")
    print("OBSERVABLE")
    print("  Detectable after-the-fact if we have information")
    print("  Example:")
    print("    - Nonce Uniqueness: Log nonces and check for repeats")
    print("")
    print("ASSUMED")
    print("  Cannot be programmatically verified; must be trusted")
    print("  Examples:")
    print("    - Nonce Unpredictability: Depends on RNG quality")
    print("    - Knowledge Soundness: Requires cryptographic assumptions")
    print("")
    
    print("=" * 80)
    print("CONCLUSION".center(80))
    print("=" * 80 + "\n")
    
    print("What I learned through these three projects:\n")
    print("1. BREAKING: Understanding how systems fail teaches us what matters")
    print("2. PROVING: Constructing proofs forces us to name our assumptions")
    print("3. REASONING: Systematically examining assumptions reveals the truth\n")
    print("Security is not magic. It's careful reasoning about what we know, and what we assume.\n")
    
    print("=" * 80 + "\n")


if __name__ == "__main__":
    main()
