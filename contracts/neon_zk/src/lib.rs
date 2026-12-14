#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::bls12_381::{Bls12381Fr, Bls12381G1Affine, G1_SERIALIZED_SIZE},
    token, Address, Bytes, BytesN, Env, String, Vec,
};

/// Minimum and maximum anonymity ring sizes for a confidential bounty pool.
pub const MIN_RING_SIZE: u32 = 2;
pub const MAX_RING_SIZE: u32 = 16;

/// Domain separation tag for RFC 9380 BLS12-381 G1 hash-to-curve (pool nullifier generator H).
const POOL_GEN_DST: &[u8] = b"NEONZK_BLS12381G1_XMD:SHA-256_SSWU_RO_";
const POOL_GEN_PREFIX: &[u8] = b"NEONZK_POOL_GEN_V1:";
const TRANSCRIPT_DOMAIN: &[u8] = b"NEONZK_CDS_OR_V1";

/// Standard BLS12-381 G1 prime-order subgroup generator G (96-byte uncompressed big-endian X || Y).
const BLS12_381_G1_GENERATOR: [u8; G1_SERIALIZED_SIZE] = [
    0x17, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94, 0x26, 0x95, 0x63, 0x8c, 0x4f, 0xa9, 0xac, 0x0f,
    0xc3, 0x68, 0x8c, 0x4f, 0x97, 0x74, 0xb9, 0x05, 0xa1, 0x4e, 0x3a, 0x3f, 0x17, 0x1b, 0xac, 0x58,
    0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef, 0xfb, 0x3a, 0xf0, 0x0a, 0xdb, 0x22, 0xc6, 0xbb,
    0x08, 0xb3, 0xf4, 0x81, 0xe3, 0xaa, 0xa0, 0xf1, 0xa0, 0x9e, 0x30, 0xed, 0x74, 0x1d, 0x8a, 0xe4,
    0xfc, 0xf5, 0xe0, 0x95, 0xd5, 0xd0, 0x0a, 0xf6, 0x00, 0xdb, 0x18, 0xcb, 0x2c, 0x04, 0xb3, 0xed,
    0xd0, 0x3c, 0xc7, 0x44, 0xa2, 0x88, 0x8a, 0xe4, 0x0c, 0xaa, 0x23, 0x29, 0x46, 0xc5, 0xe7, 0xe1,
];

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    PoolNotFound = 1,
    PoolInactive = 2,
    InvalidRingSize = 3,
    InvalidCurvePoint = 4,
    DuplicateRingMember = 5,
    InvalidAmount = 6,
    InsufficientPoolBalance = 7,
    NullifierAlreadyUsed = 8,
    MalformedProof = 9,
    NonCanonicalScalar = 10,
    InvalidZkProof = 11,
    MissingAuditCiphertext = 12,
    UnexpectedAuditCiphertext = 13,
    PoolAlreadyExhausted = 14,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    PoolCount,
    Pool(u64),
    Nullifier(u64, BytesN<96>),
    Receipt(u64, BytesN<96>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolConfig {
    pub id: u64,
    pub title: String,
    pub admin: Address,
    pub token: Address,
    pub payout_amount: i128,
    pub claimed_count: u32,
    pub remaining_balance: i128,
    pub ring: Vec<Bls12381G1Affine>,
    pub ring_root: BytesN<32>,
    pub auditor_pk: Option<Bls12381G1Affine>,
    pub active: bool,
}

/// 1-out-of-N Linkable Chaum-Pedersen CDS OR-Proof on BLS12-381 G1,
/// with optional verifiable ElGamal selective-disclosure compliance handle.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimProof {
    /// Deterministic per-pool key image I = x_k * H_pool.
    pub nullifier: Bls12381G1Affine,
    /// Per-branch challenges c_0..c_{N-1} in canonical Fr (< r).
    pub challenges: Vec<BytesN<32>>,
    /// Per-branch Schnorr responses s_0..s_{N-1} for secret key x_k.
    pub responses: Vec<BytesN<32>>,
    /// Optional ElGamal ephemeral key C1 = r_e * G (required when pool has auditor_pk).
    pub audit_c1: Option<Bls12381G1Affine>,
    /// Optional ElGamal encrypted identity C2 = P_k + r_e * A (required when pool has auditor_pk).
    pub audit_c2: Option<Bls12381G1Affine>,
    /// Optional per-branch Schnorr responses t_0..t_{N-1} for ElGamal randomness r_e.
    pub audit_responses: Vec<BytesN<32>>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimReceipt {
    pub pool_id: u64,
    pub nullifier: BytesN<96>,
    pub recipient: Address,
    pub amount: i128,
    pub audit_c1: Option<BytesN<96>>,
    pub audit_c2: Option<BytesN<96>>,
    pub ledger: u32,
}

#[contractevent(topics = ["neon_zk", "pool_created"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolCreatedEvent {
    pub pool_id: u64,
    pub admin: Address,
    pub payout_amount: i128,
    pub ring_size: u32,
    pub ring_root: BytesN<32>,
    pub audited: bool,
}

#[contractevent(topics = ["neon_zk", "pool_funded"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolFundedEvent {
    pub pool_id: u64,
    pub funder: Address,
    pub amount: i128,
    pub remaining_balance: i128,
}

#[contractevent(topics = ["neon_zk", "confidential_claim"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfidentialClaimEvent {
    pub pool_id: u64,
    pub nullifier: BytesN<96>,
    pub recipient: Address,
    pub amount: i128,
    pub claimed_count: u32,
}

#[contractevent(topics = ["neon_zk", "pool_closed"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolClosedEvent {
    pub pool_id: u64,
    pub admin: Address,
    pub refunded_amount: i128,
}

#[contract]
pub struct NeonZkContract;

#[contractimpl]
impl NeonZkContract {
    /// Create a new confidential bounty pool with an anonymity set of BLS12-381 G1 public commitments.
    /// Optionally attaches a compliance `auditor_pk` for verifiable ElGamal selective disclosure.
    pub fn create_pool(
        env: Env,
        admin: Address,
        title: String,
        token: Address,
        payout_amount: i128,
        ring: Vec<Bls12381G1Affine>,
        auditor_pk: Option<Bls12381G1Affine>,
    ) -> Result<u64, Error> {
        admin.require_auth();

        if payout_amount <= 0 {
            return Err(Error::InvalidAmount);
        }

        let ring_len = ring.len();
        if !(MIN_RING_SIZE..=MAX_RING_SIZE).contains(&ring_len) {
            return Err(Error::InvalidRingSize);
        }

        // Validate every ring commitment is a valid non-infinity G1 prime-order subgroup point,
        // ensure all commitments are pairwise distinct, and compute the canonical ring_root.
        let mut root_preimage = Bytes::new(&env);
        for i in 0..ring_len {
            let p_i = ring.get(i).unwrap();
            validate_g1_point(&env, &p_i)?;
            for j in (i + 1)..ring_len {
                let p_j = ring.get(j).unwrap();
                if p_i == p_j {
                    return Err(Error::DuplicateRingMember);
                }
            }
            root_preimage.append(&Bytes::from_slice(&env, &p_i.to_array()));
        }

        if let Some(ref auditor) = auditor_pk {
            validate_g1_point(&env, auditor)?;
        }

        let ring_root = env.crypto().sha256(&root_preimage).to_bytes();

        let pool_id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::PoolCount)
            .unwrap_or(0u64)
            + 1;
        env.storage().instance().set(&DataKey::PoolCount, &pool_id);

        let audited = auditor_pk.is_some();
        let pool = PoolConfig {
            id: pool_id,
            title,
            admin: admin.clone(),
            token,
            payout_amount,
            claimed_count: 0,
            remaining_balance: 0,
            ring,
            ring_root: ring_root.clone(),
            auditor_pk,
            active: true,
        };

        env.storage()
            .persistent()
            .set(&DataKey::Pool(pool_id), &pool);

        PoolCreatedEvent {
            pool_id,
            admin,
            payout_amount,
            ring_size: ring_len,
            ring_root,
            audited,
        }
        .publish(&env);

        Ok(pool_id)
    }

    /// Deposit XLM (via XLM SAC) or any SEP-41 token into an active confidential bounty pool.
    pub fn fund_pool(env: Env, funder: Address, pool_id: u64, amount: i128) -> Result<i128, Error> {
        funder.require_auth();

        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }

        let mut pool = load_pool(&env, pool_id)?;
        if !pool.active {
            return Err(Error::PoolInactive);
        }

        let token_client = token::Client::new(&env, &pool.token);
        token_client.transfer(&funder, &env.current_contract_address(), &amount);

        pool.remaining_balance = pool
            .remaining_balance
            .checked_add(amount)
            .ok_or(Error::InvalidAmount)?;
        let new_balance = pool.remaining_balance;

        env.storage()
            .persistent()
            .set(&DataKey::Pool(pool_id), &pool);

        PoolFundedEvent {
            pool_id,
            funder,
            amount,
            remaining_balance: new_balance,
        }
        .publish(&env);

        Ok(new_balance)
    }

    /// Privately claim a bounty payout to a fresh `recipient` address by presenting a valid
    /// 1-out-of-N Linkable Chaum-Pedersen CDS OR-Proof on BLS12-381 G1.
    ///
    /// - Does NOT reveal which member of the ring claimed.
    /// - Permissionless / relayer-compatible: Fiat-Shamir transcript binds `recipient`,
    ///   so any account or relayer can submit without altering the payout destination.
    /// - Rejects double-spends via deterministic per-pool nullifier `I = x_k * H_pool`.
    pub fn claim(
        env: Env,
        pool_id: u64,
        recipient: Address,
        proof: ClaimProof,
    ) -> Result<ClaimReceipt, Error> {
        let mut pool = load_pool(&env, pool_id)?;
        if !pool.active {
            return Err(Error::PoolInactive);
        }
        if pool.claimed_count >= pool.ring.len() {
            return Err(Error::PoolAlreadyExhausted);
        }
        if pool.remaining_balance < pool.payout_amount {
            return Err(Error::InsufficientPoolBalance);
        }

        // Validate nullifier point and reject double-spend BEFORE expensive curve MSMs.
        validate_g1_point(&env, &proof.nullifier)?;
        let nullifier_bytes = proof.nullifier.to_bytes();
        let nullifier_key = DataKey::Nullifier(pool_id, nullifier_bytes.clone());
        if env.storage().persistent().has(&nullifier_key) {
            return Err(Error::NullifierAlreadyUsed);
        }

        // Verify the 1-out-of-N Zero-Knowledge CDS OR-Proof (+ optional verifiable ElGamal audit).
        verify_claim_proof(&env, &pool, &recipient, &proof)?;

        // Commit state updates before external token transfer (checks-effects-interactions).
        env.storage().persistent().set(&nullifier_key, &true);
        pool.claimed_count += 1;
        pool.remaining_balance -= pool.payout_amount;
        let claimed_count = pool.claimed_count;
        let payout_amount = pool.payout_amount;
        let token_addr = pool.token.clone();

        env.storage()
            .persistent()
            .set(&DataKey::Pool(pool_id), &pool);

        let receipt = ClaimReceipt {
            pool_id,
            nullifier: nullifier_bytes.clone(),
            recipient: recipient.clone(),
            amount: payout_amount,
            audit_c1: proof.audit_c1.map(|p| p.to_bytes()),
            audit_c2: proof.audit_c2.map(|p| p.to_bytes()),
            ledger: env.ledger().sequence(),
        };
        env.storage()
            .persistent()
            .set(&DataKey::Receipt(pool_id, nullifier_bytes.clone()), &receipt);

        // Transfer bounty payout to fresh recipient address.
        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&env.current_contract_address(), &recipient, &payout_amount);

        ConfidentialClaimEvent {
            pool_id,
            nullifier: nullifier_bytes,
            recipient,
            amount: payout_amount,
            claimed_count,
        }
        .publish(&env);

        Ok(receipt)
    }

    /// Close a pool and refund any unclaimed XLM balance back to the pool admin.
    pub fn close_pool(env: Env, pool_id: u64) -> Result<i128, Error> {
        let mut pool = load_pool(&env, pool_id)?;
        pool.admin.require_auth();
        if !pool.active {
            return Err(Error::PoolInactive);
        }

        pool.active = false;
        let refund = pool.remaining_balance;
        pool.remaining_balance = 0;

        env.storage()
            .persistent()
            .set(&DataKey::Pool(pool_id), &pool);

        if refund > 0 {
            let token_client = token::Client::new(&env, &pool.token);
            token_client.transfer(&env.current_contract_address(), &pool.admin, &refund);
        }

        PoolClosedEvent {
            pool_id,
            admin: pool.admin,
            refunded_amount: refund,
        }
        .publish(&env);

        Ok(refund)
    }

    /// Read-only ZK proof verification helper (does not mutate state or transfer funds).
    pub fn verify_proof_readonly(
        env: Env,
        pool_id: u64,
        recipient: Address,
        proof: ClaimProof,
    ) -> Result<bool, Error> {
        let pool = load_pool(&env, pool_id)?;
        validate_g1_point(&env, &proof.nullifier)?;
        match verify_claim_proof(&env, &pool, &recipient, &proof) {
            Ok(()) => Ok(true),
            Err(Error::InvalidZkProof) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Derive the deterministic independent per-pool BLS12-381 G1 nullifier generator H_pool
    /// using Soroban's native RFC 9380 `hash_to_g1` host function.
    pub fn pool_generator(env: Env, pool_id: u64) -> Bls12381G1Affine {
        derive_pool_generator(&env, pool_id)
    }

    /// Fetch pool configuration and current accounting state.
    pub fn get_pool(env: Env, pool_id: u64) -> Option<PoolConfig> {
        env.storage().persistent().get(&DataKey::Pool(pool_id))
    }

    /// Total number of bounty pools created on this contract.
    pub fn get_pool_count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::PoolCount)
            .unwrap_or(0u64)
    }

    /// Check whether a nullifier key image has already been spent in a given pool.
    pub fn is_nullifier_used(env: Env, pool_id: u64, nullifier: BytesN<96>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::Nullifier(pool_id, nullifier))
    }

    /// Retrieve the stored on-chain claim receipt (including optional ElGamal audit handle).
    pub fn get_receipt(env: Env, pool_id: u64, nullifier: BytesN<96>) -> Option<ClaimReceipt> {
        env.storage()
            .persistent()
            .get(&DataKey::Receipt(pool_id, nullifier))
    }
}

fn load_pool(env: &Env, pool_id: u64) -> Result<PoolConfig, Error> {
    env.storage()
        .persistent()
        .get(&DataKey::Pool(pool_id))
        .ok_or(Error::PoolNotFound)
}

fn is_g1_infinity(p: &Bls12381G1Affine) -> bool {
    let bytes = p.to_array();
    (bytes[0] & 0x40) != 0
}

fn validate_g1_point(env: &Env, p: &Bls12381G1Affine) -> Result<(), Error> {
    if is_g1_infinity(p) {
        return Err(Error::InvalidCurvePoint);
    }
    let bls = env.crypto().bls12_381();
    if !bls.g1_is_on_curve(p) || !bls.g1_is_in_subgroup(p) {
        return Err(Error::InvalidCurvePoint);
    }
    Ok(())
}

fn parse_canonical_fr(raw: &BytesN<32>) -> Result<Bls12381Fr, Error> {
    let fr = Bls12381Fr::from_bytes(raw.clone());
    if fr.to_bytes() != *raw {
        return Err(Error::NonCanonicalScalar);
    }
    Ok(fr)
}

fn address_to_utf8_bytes(env: &Env, addr: &Address) -> Bytes {
    let s = addr.to_string();
    let len = s.len() as usize;
    let mut buf = [0u8; 128];
    s.copy_into_slice(&mut buf[..len]);
    Bytes::from_slice(env, &buf[..len])
}

fn derive_pool_generator(env: &Env, pool_id: u64) -> Bls12381G1Affine {
    let mut msg = Bytes::from_slice(env, POOL_GEN_PREFIX);
    msg.append(&address_to_utf8_bytes(env, &env.current_contract_address()));
    msg.append(&Bytes::from_slice(env, &pool_id.to_be_bytes()));
    let dst = Bytes::from_slice(env, POOL_GEN_DST);
    env.crypto().bls12_381().hash_to_g1(&msg, &dst)
}

fn verify_claim_proof(
    env: &Env,
    pool: &PoolConfig,
    recipient: &Address,
    proof: &ClaimProof,
) -> Result<(), Error> {
    let n = pool.ring.len();
    if proof.challenges.len() != n || proof.responses.len() != n {
        return Err(Error::MalformedProof);
    }

    let audited = pool.auditor_pk.is_some();
    if audited {
        if proof.audit_c1.is_none() || proof.audit_c2.is_none() || proof.audit_responses.len() != n
        {
            return Err(Error::MissingAuditCiphertext);
        }
    } else if proof.audit_c1.is_some()
        || proof.audit_c2.is_some()
        || !proof.audit_responses.is_empty()
    {
        return Err(Error::UnexpectedAuditCiphertext);
    }

    let bls = env.crypto().bls12_381();
    let g = Bls12381G1Affine::from_bytes(BytesN::from_array(env, &BLS12_381_G1_GENERATOR));
    let h = derive_pool_generator(env, pool.id);
    let zero_fr = Bls12381Fr::from_bytes(BytesN::from_array(env, &[0u8; 32]));

    let mut transcript = Bytes::from_slice(env, TRANSCRIPT_DOMAIN);
    transcript.append(&address_to_utf8_bytes(env, &env.current_contract_address()));
    transcript.append(&Bytes::from_slice(env, &pool.id.to_be_bytes()));
    transcript.append(&address_to_utf8_bytes(env, recipient));
    transcript.append(&Bytes::from_slice(env, &pool.ring_root.to_array()));
    transcript.append(&Bytes::from_slice(env, &proof.nullifier.to_array()));

    let audit_ctx: Option<(Bls12381G1Affine, Bls12381G1Affine, Bls12381G1Affine)> =
        if let Some(ref auditor) = pool.auditor_pk {
            let c1 = proof.audit_c1.clone().unwrap();
            let c2 = proof.audit_c2.clone().unwrap();
            validate_g1_point(env, &c1)?;
            validate_g1_point(env, &c2)?;

            transcript.append(&Bytes::from_slice(env, &[1u8]));
            transcript.append(&Bytes::from_slice(env, &auditor.to_array()));
            transcript.append(&Bytes::from_slice(env, &c1.to_array()));
            transcript.append(&Bytes::from_slice(env, &c2.to_array()));
            Some((auditor.clone(), c1, c2))
        } else {
            transcript.append(&Bytes::from_slice(env, &[0u8]));
            None
        };

    let mut c_sum = zero_fr.clone();

    for i in 0..n {
        let p_i = pool.ring.get(i).unwrap();
        let c_i = parse_canonical_fr(&proof.challenges.get(i).unwrap())?;
        let s_i = parse_canonical_fr(&proof.responses.get(i).unwrap())?;
        let neg_c_i = bls.fr_sub(&zero_fr, &c_i);

        c_sum = bls.fr_add(&c_sum, &c_i);

        // Reconstruct Schnorr commitments:
        //   A_i = s_i * G - c_i * P_i
        //   B_i = s_i * H - c_i * I
        let a_pts = Vec::from_array(env, [g.clone(), p_i.clone()]);
        let a_scs = Vec::from_array(env, [s_i.clone(), neg_c_i.clone()]);
        let a_i = bls.g1_msm(a_pts, a_scs);

        let b_pts = Vec::from_array(env, [h.clone(), proof.nullifier.clone()]);
        let b_scs = Vec::from_array(env, [s_i, neg_c_i.clone()]);
        let b_i = bls.g1_msm(b_pts, b_scs);

        transcript.append(&Bytes::from_slice(env, &a_i.to_array()));
        transcript.append(&Bytes::from_slice(env, &b_i.to_array()));

        if let Some((ref auditor, ref c1, ref c2)) = audit_ctx {
            let t_i = parse_canonical_fr(&proof.audit_responses.get(i).unwrap())?;

            // Reconstruct verifiable ElGamal selective-disclosure commitments:
            //   E_i = t_i * G - c_i * C1
            //   F_i = t_i * A - c_i * (C2 - P_i)
            let e_pts = Vec::from_array(env, [g.clone(), c1.clone()]);
            let e_scs = Vec::from_array(env, [t_i.clone(), neg_c_i.clone()]);
            let e_i = bls.g1_msm(e_pts, e_scs);

            let c2_minus_pi = bls.g1_add(c2, &(-p_i));
            let f_pts = Vec::from_array(env, [auditor.clone(), c2_minus_pi]);
            let f_scs = Vec::from_array(env, [t_i, neg_c_i]);
            let f_i = bls.g1_msm(f_pts, f_scs);

            transcript.append(&Bytes::from_slice(env, &e_i.to_array()));
            transcript.append(&Bytes::from_slice(env, &f_i.to_array()));
        }
    }

    let digest = env.crypto().sha256(&transcript).to_bytes();
    let expected_c = Bls12381Fr::from_bytes(digest);

    if c_sum != expected_c {
        return Err(Error::InvalidZkProof);
    }

    Ok(())
}

#[cfg(test)]
mod test;
