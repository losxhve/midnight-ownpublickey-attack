// =============================================================================
// Attack PoC — Why ownPublicKey() Can't Be Trusted for Access Control
// Bounty #295 — Midnight Blockchain Security Research
// =============================================================================
//
// This Proof-of-Concept demonstrates the critical vulnerability of using
// ownPublicKey() (or equivalent identity-claim patterns) for access control
// in Zero-Knowledge circuits.
//
// KEY INSIGHT:
// In ZK circuits, ownPublicKey() compiles to an unconstrained private input
// (witness). The prover can supply ANY value — the circuit never verifies
// that the prover possesses the corresponding private key.
//
// ATTACK OUTLINE:
//   Phase 1: Initialize contracts with admin credentials
//   Phase 2: Demonstrate legitimate transactions work on both contracts
//   Phase 3: Attack! — Attacker bypasses vulnerable contract using an
//             observed public key, while failing against the secure contract
//   Phase 4: Summary and comparison table
//
// RUN:
//   npx tsx src/attack-poc.ts
// =============================================================================

import { createHash } from 'node:crypto';

// ─────────────────────────────────────────────────────────────────────────────
// Type Definitions
// ─────────────────────────────────────────────────────────────────────────────

/** Simulated on-chain contract state */
interface ContractState {
    adminPubKey: Uint8Array;       // Vulnerable contract: stores raw public key
    adminCommitment: Uint8Array;   // Secure contract: stores persistentHash commitment
    balance: bigint;
}

/** Transaction parameters */
interface Transaction {
    circuitName: string;
    amount: bigint;
    attacker: string;
}

// ─────────────────────────────────────────────────────────────────────────────
// Utility Functions
// ─────────────────────────────────────────────────────────────────────────────

/** Convert hex string to Uint8Array */
function hexToBytes(hex: string): Uint8Array {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
}

/** Convert Uint8Array to hex string */
function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}

/** Compute SHA-256 hash (simulates persistentHash in Compact) */
function sha256(data: Uint8Array): Uint8Array {
    return createHash('sha256').update(data).digest();
}

/** Generate a random 32-byte key */
function generateRandomKey(): Uint8Array {
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
        key[i] = Math.floor(Math.random() * 256);
    }
    return key;
}

// ─────────────────────────────────────────────────────────────────────────────
// Contract Verification Logic (Simulated)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * VULNERABLE verification — simulates ownPublicKey() behavior.
 *
 * This function only checks byte equality between the claimed public key
 * and the stored admin public key. It NEVER verifies that the caller
 * possesses the corresponding private key.
 *
 * In a real ZK circuit, this is what happens:
 *   - claimedPubKey is an UNCONSTRAINED witness
 *   - The circuit asserts: claimedPubKey == storedAdminPubKey
 *   - The prover can set claimedPubKey to ANY value that passes the check
 *   - No ownership proof is required
 *
 * @param claimedPubKey - The public key the prover claims to be (unconstrained)
 * @param storedAdminPubKey - The admin public key stored on-chain
 * @returns true if byte-wise comparison passes (ALWAYS bypassable)
 */
function vulnerableVerify(
    claimedPubKey: Uint8Array,
    storedAdminPubKey: Uint8Array,
): boolean {
    const claimedHex = bytesToHex(claimedPubKey);
    const storedHex = bytesToHex(storedAdminPubKey);

    if (claimedHex !== storedHex) {
        console.log('  ❌ Public key mismatch — verification FAILED');
        return false;
    }

    console.log('  ✅ Public key MATCHES! Verification PASSED');
    console.log('     ⚠️  But this is an ILLUSION of security —');
    console.log('     ⚠️  The prover was never asked to prove ownership!');
    return true;
}

/**
 * SECURE verification — simulates witness + persistentHash pattern.
 *
 * This function verifies that the prover KNOWS the secret key whose hash
 * matches the on-chain commitment. Unlike the vulnerable version, this
 * is a GENUINE knowledge proof.
 *
 * In a real ZK circuit:
 *   - secretKey is a CONSTRAINED witness
 *   - The circuit asserts: persistentHash(secretKey) == storedCommitment
 *   - Hash pre-image resistance prevents forging
 *   - Only the person who knows the original secret can pass
 *
 * @param secretKey - The secret key provided as witness
 * @param storedCommitment - The persistentHash commitment stored on-chain
 * @returns true if hash matches (REAL security)
 */
function secureVerify(
    secretKey: Uint8Array,
    storedCommitment: Uint8Array,
): boolean {
    const computedCommitment = sha256(secretKey);
    const computedHex = bytesToHex(computedCommitment);
    const storedHex = bytesToHex(storedCommitment);

    if (computedHex !== storedHex) {
        console.log('  ❌ Secret key hash does not match commitment — FAILED');
        return false;
    }

    console.log('  ✅ Secret key verified! Prover KNOWS the correct secret');
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Attack Phases
// ─────────────────────────────────────────────────────────────────────────────

/**
 * PHASE 1: Contract Initialization
 *
 * The legitimate admin generates their keys and initializes both contracts.
 * The vulnerable contract stores the raw public key on-chain.
 * The secure contract stores only persistentHash(secretKey) on-chain.
 */
function phase1Initialize(): { state: ContractState; adminPubKey: Uint8Array; adminSecret: Uint8Array } {
    console.log('');
    console.log('╔══════════════════════════════════════════════════════════╗');
    console.log('║   PHASE 1: Contract Initialization                       ║');
    console.log('╚══════════════════════════════════════════════════════════╝');
    console.log('');

    // Generate admin credentials
    const adminPubKey = hexToBytes('024d4b6cd1362232aba4f7a93d0a2d3a5e8f1c2b6a7d8e9f0a1b2c3d4e5f6a7b');
    const adminSecret = generateRandomKey();

    console.log(`  Admin Public Key:    ${bytesToHex(adminPubKey)}`);
    console.log(`  Admin Secret Key:    ${bytesToHex(adminSecret)}`);
    console.log(`  Secret Commitment:   ${bytesToHex(sha256(adminSecret))}`);
    console.log('');

    const state: ContractState = {
        adminPubKey,                         // Vulnerable: stores raw public key
        adminCommitment: sha256(adminSecret), // Secure: stores hash commitment
        balance: 1000n,
    };

    console.log('  ✅ BOTH contracts initialized');
    console.log(`     Vulnerable contract stores: adminPubKey    = ${bytesToHex(state.adminPubKey)}`);
    console.log(`     Secure contract stores:     adminCommitment = ${bytesToHex(state.adminCommitment)}`);
    console.log('');

    return { state, adminPubKey, adminSecret };
}

/**
 * PHASE 2: Legitimate Transaction
 *
 * The admin uses their credentials to withdraw funds from both contracts.
 * Both contracts work correctly for the legitimate owner.
 */
function phase2LegitimateTransaction(state: ContractState, adminPubKey: Uint8Array, adminSecret: Uint8Array): void {
    console.log('╔══════════════════════════════════════════════════════════╗');
    console.log('║   PHASE 2: Legitimate Transaction (Admin Withdrawal)     ║');
    console.log('╚══════════════════════════════════════════════════════════╝');
    console.log('');

    const amount = 100n;

    // ── Vulnerable Contract ──
    console.log('  ┌─ [Vulnerable Contract] Admin submits withdrawal...');
    console.log(`  │  Provided: claimedPubKey  = ${bytesToHex(adminPubKey)}`);
    console.log(`  │  Stored:   storedAdminKey = ${bytesToHex(state.adminPubKey)}`);
    console.log(`  │  Request:  withdraw ${amount} tokens`);
    console.log('  └────────────────────────────────────────────────────────');
    const vulnResult = vulnerableVerify(adminPubKey, state.adminPubKey);
    if (vulnResult) {
        console.log(`  ✅ Admin withdrew ${amount} tokens (vulnerable contract)`);
    }
    console.log('');

    // ── Secure Contract ──
    console.log('  ┌─ [Secure Contract] Admin submits withdrawal...');
    console.log(`  │  Provided:  secretKey        = ${bytesToHex(adminSecret)}`);
    console.log(`  │  Stored:    adminCommitment   = ${bytesToHex(state.adminCommitment)}`);
    console.log(`  │  Computed:  sha256(secretKey) = ${bytesToHex(sha256(adminSecret))}`);
    console.log(`  │  Request:   withdraw ${amount} tokens`);
    console.log('  └────────────────────────────────────────────────────────');
    const secureResult = secureVerify(adminSecret, state.adminCommitment);
    if (secureResult) {
        console.log(`  ✅ Admin withdrew ${amount} tokens (secure contract)`);
    }
    console.log('');

    console.log('  ▶ Both contracts work correctly for the legitimate admin.');
    console.log('  ▶ The admin knows their credentials, so both paths succeed.');
    console.log('');
}

/**
 * PHASE 3: ATTACK!
 *
 * The attacker (Mallory) observes a legitimate transaction and extracts
 * the admin's public key. She then attempts to drain funds from both
 * contracts.
 *
 * KEY RESULT:
 *   - Vulnerable contract: ATTACK SUCCEEDS — the public key alone is
 *     sufficient to bypass authentication.
 *   - Secure contract: ATTACK FAILS — the attacker doesn't know the
 *     secret key, so she cannot produce a matching hash.
 */
function phase3Attack(state: ContractState): void {
    console.log('╔══════════════════════════════════════════════════════════╗');
    console.log('║   ⚠️  PHASE 3: ATTACK DEMONSTRATION                       ║');
    console.log('╚══════════════════════════════════════════════════════════╝');
    console.log('');

    const attacker = 'Mallory';
    const attackAmount = 999n;

    console.log(`  [${attacker}'s Perspective]`);
    console.log('');
    console.log('  Step 1: Observe legitimate transaction on the blockchain...');
    console.log(`          Extracted admin public key: ${bytesToHex(state.adminPubKey)}`);
    console.log('');
    console.log('  Step 2: The attacker does NOT know the admin\'s secret key.');
    console.log('          She only has the public key (which is public info).');
    console.log('');

    // ─────────────────────────────────────────────────────────────────────────
    // ATTACK ON VULNERABLE CONTRACT
    // ─────────────────────────────────────────────────────────────────────────

    console.log('  ┌─────────────────────────────────────────────────────────┐');
    console.log('  │  ATTACK on [Vulnerable Contract - ownPublicKey()]       │');
    console.log('  │  Method: Replay the admin\'s public key as the witness   │');
    console.log('  │  Knowledge required: NONE — just the public key bytes   │');
    console.log('  └─────────────────────────────────────────────────────────┘');
    console.log('');

    console.log(`  ${attacker}'s transaction:`);
    console.log(`    claimedPubKey:   ${bytesToHex(state.adminPubKey)} (copied from blockchain)`);
    console.log(`    storedAdminKey:  ${bytesToHex(state.adminPubKey)}`);
    console.log(`    amount:          ${attackAmount} tokens`);
    console.log('');

    console.log('  [Inside the ZK circuit]');
    console.log('  The vulnerable circuit checks:');
    console.log('    assert(claimedPubKey == storedAdminPubKey)');
    console.log('  Both values are the same public key → CHECK PASSES');
    console.log('  The circuit NEVER checks if the prover owns the private key!');
    console.log('');

    const attack1Result = vulnerableVerify(state.adminPubKey, state.adminPubKey);

    if (attack1Result) {
        console.log('');
        console.log('  ┌─────────────────────────────────────────────────────────┐');
        console.log('  │  🚨  ATTACK SUCCEEDED!                                  │');
        console.log('  └─────────────────────────────────────────────────────────┘');
        console.log(`  🚨 ${attacker} withdrew ${attackAmount} tokens from the vulnerable contract!`);
        console.log('');
        console.log('  ROOT CAUSE:');
        console.log('  ownPublicKey() in ZK circuits is an UNCONSTRAINED private input.');
        console.log('  The circuit constraint is: claimedPubKey == storedAdminPubKey');
        console.log('  But NO constraint binds claimedPubKey to the actual transaction');
        console.log('  submitter. The attacker only needs to KNOW the public key value,');
        console.log('  not POSSESS the corresponding private key.');
        console.log('');
        console.log('  In the real world, this is equivalent to a passport check that');
        console.log('  only verifies the name on the passport matches a registry, but');
        console.log('  NEVER checks if the photo matches the person holding it.');
        console.log('');
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ATTACK ON SECURE CONTRACT
    // ─────────────────────────────────────────────────────────────────────────

    console.log('  ┌─────────────────────────────────────────────────────────┐');
    console.log('  │  ATTEMPT on [Secure Contract - witness + persistentHash]│');
    console.log('  │  Method: Try to reverse-engineer the secret key         │');
    console.log('  │  from the on-chain commitment                           │');
    console.log('  └─────────────────────────────────────────────────────────┘');
    console.log('');

    console.log(`  ${attacker} analyzes the secure contract:`);
    console.log(`    On-chain commitment: ${bytesToHex(state.adminCommitment)}`);
    console.log(`    This is SHA-256(adminSecret) — a 32-byte hash.`);
    console.log('');
    console.log('  [Inside the ZK circuit]');
    console.log('  The secure circuit checks:');
    console.log('    assert(persistentHash(secretKey) == storedCommitment)');
    console.log('  The attacker would need to find a secretKey such that');
    console.log('  SHA-256(secretKey) == storedCommitment.');
    console.log('  This is a PRE-IMAGE ATTACK on SHA-256 — computationally');
    console.log('  infeasible with current technology.');
    console.log('');

    console.log(`  ${attacker} tries random guessing...`);
    const guessKey = generateRandomKey();
    console.log(`    Guessed key: ${bytesToHex(guessKey)}`);
    console.log(`    Computed hash: ${bytesToHex(sha256(guessKey))}`);
    console.log(`    Expected hash: ${bytesToHex(state.adminCommitment)}`);
    console.log('');

    const attack2Result = secureVerify(guessKey, state.adminCommitment);

    if (!attack2Result) {
        console.log('');
        console.log('  ┌─────────────────────────────────────────────────────────┐');
        console.log('  │  ✅ SECURE CONTRACT WITHSTOOD THE ATTACK                │');
        console.log('  └─────────────────────────────────────────────────────────┘');
        console.log('  ✅ The secure contract was NOT compromised!');
        console.log('');
        console.log('  WHY IT WORKS:');
        console.log('  1. persistentHash (SHA-256) is a ONE-WAY function.');
        console.log('  2. The on-chain commitment reveals nothing about the secret.');
        console.log('  3. The prover must KNOW the original secret key.');
        console.log('  4. Without the secret, the attacker cannot construct a valid proof.');
        console.log('');
        console.log('  This is the correct ZK access control pattern:');
        console.log('    "Prove what you KNOW, not who you CLAIM to be."');
        console.log('');
    }
}

/**
 * PHASE 4: Summary and Comparison
 *
 * A structured comparison of the vulnerable and secure approaches,
 * highlighting the key lessons for Compact contract developers.
 */
function phase4Summary(): void {
    console.log('╔══════════════════════════════════════════════════════════╗');
    console.log('║   SUMMARY: ownPublicKey() vs witness + persistentHash    ║');
    console.log('╚══════════════════════════════════════════════════════════╝');
    console.log('');

    console.log('  ┌──────────────────────────────────────────────────────────────┐');
    console.log('  │  COMPARISON TABLE                                           │');
    console.log('  ├────────────────────────────┬─────────────────────────────────┤');
    console.log('  │  ownPublicKey() (UNSAFE)    │  witness + persistentHash (SAFE)│');
    console.log('  ├────────────────────────────┼─────────────────────────────────┤');
    console.log('  │  Input: Unconstrained       │  Input: Constrained witness    │');
    console.log('  │  private_input              │  (secret key)                  │');
    console.log('  ├────────────────────────────┼─────────────────────────────────┤');
    console.log('  │  On-chain: Raw public key   │  On-chain: SHA-256 hash        │');
    console.log('  │  (leaks identity)           │  (reveals nothing)             │');
    console.log('  ├────────────────────────────┼─────────────────────────────────┤');
    console.log('  │  Verification: Byte equality│  Verification: Hash verification│');
    console.log('  │  (trivially bypassable)     │  (cryptographically binding)   │');
    console.log('  ├────────────────────────────┼─────────────────────────────────┤');
    console.log('  │  Attack difficulty: ZERO    │  Attack difficulty: INFEAISIBLE│');
    console.log('  │  (public key is public!)    │  (SHA-256 pre-image attack)    │');
    console.log('  ├────────────────────────────┼─────────────────────────────────┤');
    console.log('  │  Prover proves: "I claim"   │  Prover proves: "I know"       │');
    console.log('  └────────────────────────────┴─────────────────────────────────┘');
    console.log('');

    console.log('  ── KEY LESSONS ──');
    console.log('');
    console.log('  1. In ZK circuits, "who you are" CANNOT be directly proven.');
    console.log('     Public keys are public — anyone can see and reuse them.');
    console.log('');
    console.log('  2. "What you know" IS the correct foundation for ZK access control.');
    console.log('     Knowledge (secrets, pre-images) is what ZK proofs excel at.');
    console.log('');
    console.log('  3. persistentHash binds knowledge to on-chain state securely.');
    console.log('     The commitment is publicly verifiable but reveals nothing.');
    console.log('');
    console.log('  4. Never use unconstrained inputs for access control decisions.');
    console.log('     Every private input in a ZK circuit can be arbitrarily set');
    console.log('     by the prover unless constrained by the circuit logic.');
    console.log('');
    console.log('  5. Always ask: "What is this witness actually proving?"');
    console.log('     If the answer is "that two values are equal" without proving');
    console.log('     ownership or knowledge, the design is likely broken.');
    console.log('');
}

// ─────────────────────────────────────────────────────────────────────────────
// Main Entry Point
// ─────────────────────────────────────────────────────────────────────────────

function runAttackPoc(): void {
    console.log('');
    console.log('  ██████╗  ██████╗ ███████╗    ██████╗ ██████╗  ██████╗');
    console.log('  ██╔══██╗██╔═══██╗██╔════╝    ██╔══██╗██╔══██╗██╔═══██╗');
    console.log('  ██████╔╝██║   ██║███████╗    ██████╔╝██████╔╝██║   ██║');
    console.log('  ██╔═══╝ ██║   ██║╚════██║    ██╔═══╝ ██╔══██╗██║   ██║');
    console.log('  ██║     ╚██████╔╝███████║    ██║     ██║  ██║╚██████╔╝');
    console.log('  ╚═╝      ╚═════╝ ╚══════╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝');
    console.log('');
    console.log('  Why ownPublicKey() Can\'t Be Trusted for Access Control');
    console.log('  ======================================================');
    console.log('  Bounty #295 — Midnight Blockchain Security Research');
    console.log('');
    console.log('  This PoC demonstrates a critical vulnerability in ZK-based');
    console.log('  smart contracts: using ownPublicKey() for identity verification.');
    console.log('  In ZK circuits, ownPublicKey() is an UNCONSTRAINED witness');
    console.log('  that the prover can arbitrarily set, completely bypassing');
    console.log('  access controls.');
    console.log('');

    const { state, adminPubKey, adminSecret } = phase1Initialize();
    phase2LegitimateTransaction(state, adminPubKey, adminSecret);
    phase3Attack(state);
    phase4Summary();

    console.log('  ════════════════════════════════════════════════════════');
    console.log('  End of PoC — Bounty #295');
    console.log('  ════════════════════════════════════════════════════════');
    console.log('');
}

// Execute when run directly
runAttackPoc();
