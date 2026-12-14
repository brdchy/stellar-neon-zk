#![cfg(test)]

extern crate std;

use super::*;
use soroban_sdk::{
    testutils::Address as _,
    token::{Client as TokenClient, StellarAssetClient},
    Address, Bytes, BytesN, Env, String, Vec,
};

fn scalar_from_u64(env: &Env, v: u64) -> Bls12381Fr {
    let mut buf = [0u8; 32];
    buf[24..32].copy_from_slice(&v.to_be_bytes());
    Bls12381Fr::from_bytes(BytesN::from_array(env, &buf))
}

fn scalar_from_seed(env: &Env, tag: &[u8], idx: u32) -> Bls12381Fr {
    let mut data = Bytes::from_slice(env, tag);
    data.append(&Bytes::from_slice(env, &idx.to_be_bytes()));
    let h = env.crypto().sha256(&data).to_bytes();
    Bls12381Fr::from_bytes(h)
}

fn g1_gen(env: &Env) -> Bls12381G1Affine {
    Bls12381G1Affine::from_bytes(BytesN::from_array(env, &BLS12_381_G1_GENERATOR))
}

fn build_proof(
    env: &Env,
    contract_id: &Address,
    pool: &PoolConfig,
    h_pool: &Bls12381G1Affine,
    secret_index: usize,
    secret_x: &Bls12381Fr,
    recipient: &Address,
    nonce_tag: &[u8],
    override_audit_pk: Option<Bls12381G1Affine>,
) -> ClaimProof {
    let bls = env.crypto().bls12_381();
    let g = g1_gen(env);
    let zero_fr = scalar_from_u64(env, 0);
    let n = pool.ring.len() as usize;

    let nullifier = bls.g1_mul(h_pool, secret_x);

    let (audit_c1, audit_c2, audit_r) = if let Some(ref auditor) = pool.auditor_pk {
        let r_e = scalar_from_seed(env, nonce_tag, 9999);
        let c1 = bls.g1_mul(&g, &r_e);
        let target_pk = override_audit_pk.unwrap_or_else(|| pool.ring.get(secret_index as u32).unwrap());
        let c2 = bls.g1_add(&target_pk, &bls.g1_mul(auditor, &r_e));
        (Some(c1), Some(c2), Some(r_e))
    } else {
        (None, None, None)
    };

    let w = scalar_from_seed(env, nonce_tag, 7777);
    let u = scalar_from_seed(env, nonce_tag, 8888);

    let mut challenges_fr: std::vec::Vec<Bls12381Fr> = std::vec::Vec::with_capacity(n);
    let mut responses_fr: std::vec::Vec<Bls12381Fr> = std::vec::Vec::with_capacity(n);
    let mut audit_resp_fr: std::vec::Vec<Bls12381Fr> = std::vec::Vec::with_capacity(n);

    let mut transcript = Bytes::from_slice(env, TRANSCRIPT_DOMAIN);
    transcript.append(&address_to_utf8_bytes(env, contract_id));
    transcript.append(&Bytes::from_slice(env, &pool.id.to_be_bytes()));
    transcript.append(&address_to_utf8_bytes(env, recipient));
    transcript.append(&Bytes::from_slice(env, &pool.ring_root.to_array()));
    transcript.append(&Bytes::from_slice(env, &nullifier.to_array()));

    if let Some(ref auditor) = pool.auditor_pk {
        transcript.append(&Bytes::from_slice(env, &[1u8]));
        transcript.append(&Bytes::from_slice(env, &auditor.to_array()));
        transcript.append(&Bytes::from_slice(env, &audit_c1.as_ref().unwrap().to_array()));
        transcript.append(&Bytes::from_slice(env, &audit_c2.as_ref().unwrap().to_array()));
    } else {
        transcript.append(&Bytes::from_slice(env, &[0u8]));
    }

    let mut sim_c_sum = zero_fr.clone();

    for i in 0..n {
        let p_i = pool.ring.get(i as u32).unwrap();
        if i == secret_index {
            challenges_fr.push(zero_fr.clone());
            responses_fr.push(zero_fr.clone());
            if pool.auditor_pk.is_some() {
                audit_resp_fr.push(zero_fr.clone());
            }
            let a_k = bls.g1_mul(&g, &w);
            let b_k = bls.g1_mul(h_pool, &w);
            transcript.append(&Bytes::from_slice(env, &a_k.to_array()));
            transcript.append(&Bytes::from_slice(env, &b_k.to_array()));

            if let Some(ref auditor) = pool.auditor_pk {
                let e_k = bls.g1_mul(&g, &u);
                let f_k = bls.g1_mul(auditor, &u);
                transcript.append(&Bytes::from_slice(env, &e_k.to_array()));
                transcript.append(&Bytes::from_slice(env, &f_k.to_array()));
            }
        } else {
            let c_i = scalar_from_seed(env, nonce_tag, 100 + i as u32);
            let s_i = scalar_from_seed(env, nonce_tag, 200 + i as u32);
            let neg_c_i = bls.fr_sub(&zero_fr, &c_i);
            sim_c_sum = bls.fr_add(&sim_c_sum, &c_i);

            let a_i = bls.g1_msm(
                Vec::from_array(env, [g.clone(), p_i.clone()]),
                Vec::from_array(env, [s_i.clone(), neg_c_i.clone()]),
            );
            let b_i = bls.g1_msm(
                Vec::from_array(env, [h_pool.clone(), nullifier.clone()]),
                Vec::from_array(env, [s_i.clone(), neg_c_i.clone()]),
            );
            transcript.append(&Bytes::from_slice(env, &a_i.to_array()));
            transcript.append(&Bytes::from_slice(env, &b_i.to_array()));

            challenges_fr.push(c_i);
            responses_fr.push(s_i);

            if let Some(ref auditor) = pool.auditor_pk {
                let t_i = scalar_from_seed(env, nonce_tag, 300 + i as u32);
                let c1 = audit_c1.as_ref().unwrap();
                let c2 = audit_c2.as_ref().unwrap();
                let e_i = bls.g1_msm(
                    Vec::from_array(env, [g.clone(), c1.clone()]),
                    Vec::from_array(env, [t_i.clone(), neg_c_i.clone()]),
                );
                let c2_minus_pi = bls.g1_add(c2, &(-p_i));
                let f_i = bls.g1_msm(
                    Vec::from_array(env, [auditor.clone(), c2_minus_pi]),
                    Vec::from_array(env, [t_i.clone(), neg_c_i]),
                );
                transcript.append(&Bytes::from_slice(env, &e_i.to_array()));
                transcript.append(&Bytes::from_slice(env, &f_i.to_array()));
                audit_resp_fr.push(t_i);
            }
        }
    }

    let c_total = Bls12381Fr::from_bytes(env.crypto().sha256(&transcript).to_bytes());
    let c_k = bls.fr_sub(&c_total, &sim_c_sum);
    let s_k = bls.fr_add(&w, &bls.fr_mul(&c_k, secret_x));
    challenges_fr[secret_index] = c_k.clone();
    responses_fr[secret_index] = s_k;

    if let Some(r_e) = audit_r {
        let t_k = bls.fr_add(&u, &bls.fr_mul(&c_k, &r_e));
        audit_resp_fr[secret_index] = t_k;
    }

    let mut challenges = Vec::new(env);
    let mut responses = Vec::new(env);
    let mut audit_responses = Vec::new(env);
    for i in 0..n {
        challenges.push_back(challenges_fr[i].to_bytes());
        responses.push_back(responses_fr[i].to_bytes());
        if pool.auditor_pk.is_some() {
            audit_responses.push_back(audit_resp_fr[i].to_bytes());
        }
    }

    ClaimProof {
        nullifier,
        challenges,
        responses,
        audit_c1,
        audit_c2,
        audit_responses,
    }
}

fn setup_env() -> (
    Env,
    Address,
    NeonZkContractClient<'static>,
    Address,
    Address,
    TokenClient<'static>,
) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(NeonZkContract, ());
    let client = NeonZkContractClient::new(&env, &contract_id);

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
    let token_id = sac.address();
    let sac_client = StellarAssetClient::new(&env, &token_id);
    let token_client = TokenClient::new(&env, &token_id);

    let admin = Address::generate(&env);
    sac_client.mint(&admin, &1_000_000_0000000i128);

    (env, contract_id, client, admin, token_id, token_client)
}

fn make_ring(env: &Env, count: u32, tag: &[u8]) -> (std::vec::Vec<Bls12381Fr>, Vec<Bls12381G1Affine>) {
    let bls = env.crypto().bls12_381();
    let g = g1_gen(env);
    let mut secrets = std::vec::Vec::new();
    let mut ring = Vec::new(env);
    for i in 0..count {
        let sk = scalar_from_seed(env, tag, i + 1);
        let pk = bls.g1_mul(&g, &sk);
        secrets.push(sk);
        ring.push_back(pk);
    }
    (secrets, ring)
}

#[test]
fn test_anonymous_bounty_claim_and_double_spend_rejection() {
    let (env, contract_id, client, admin, token_id, token) = setup_env();
    let (secrets, ring) = make_ring(&env, 5, b"bounty_ring_1");

    let payout = 50_0000000i128; // 50 XLM
    let pool_id = client.create_pool(
        &admin,
        &String::from_str(&env, "Zero-Knowledge Audit Bounty"),
        &token_id,
        &payout,
        &ring,
        &None,
    );
    assert_eq!(pool_id, 1);
    assert_eq!(client.get_pool_count(), 1);

    let new_bal = client.fund_pool(&admin, &pool_id, &(payout * 3));
    assert_eq!(new_bal, payout * 3);

    let pool = client.get_pool(&pool_id).unwrap();
    let h_pool = client.pool_generator(&pool_id);

    // Contributor #2 claims privately to a brand-new fresh recipient address.
    let fresh_recipient = Address::generate(&env);
    let proof = build_proof(
        &env,
        &contract_id,
        &pool,
        &h_pool,
        2,
        &secrets[2],
        &fresh_recipient,
        b"claim_nonce_alpha",
        None,
    );

    assert!(client.verify_proof_readonly(&pool_id, &fresh_recipient, &proof));

    let receipt = client.claim(&pool_id, &fresh_recipient, &proof);
    assert_eq!(receipt.pool_id, pool_id);
    assert_eq!(receipt.amount, payout);
    assert_eq!(receipt.recipient, fresh_recipient);
    assert_eq!(token.balance(&fresh_recipient), payout);
    assert!(client.is_nullifier_used(&pool_id, &receipt.nullifier));

    let updated_pool = client.get_pool(&pool_id).unwrap();
    assert_eq!(updated_pool.claimed_count, 1);
    assert_eq!(updated_pool.remaining_balance, payout * 2);

    // Double-spend attempt #1: replay exact same proof.
    let res_replay = client.try_claim(&pool_id, &fresh_recipient, &proof);
    assert_eq!(res_replay, Err(Ok(Error::NullifierAlreadyUsed)));

    // Double-spend attempt #2: same secret key generates a FRESH proof with NEW nonces & NEW recipient.
    let second_recipient = Address::generate(&env);
    let proof_double = build_proof(
        &env,
        &contract_id,
        &updated_pool,
        &h_pool,
        2,
        &secrets[2],
        &second_recipient,
        b"claim_nonce_double_spend",
        None,
    );
    assert_eq!(proof_double.nullifier, proof.nullifier); // Deterministic per-pool nullifier!
    let res_double = client.try_claim(&pool_id, &second_recipient, &proof_double);
    assert_eq!(res_double, Err(Ok(Error::NullifierAlreadyUsed)));
    assert_eq!(token.balance(&second_recipient), 0);

    // Another eligible member (#4) CAN still claim cleanly!
    let recipient_4 = Address::generate(&env);
    let proof_4 = build_proof(
        &env,
        &contract_id,
        &updated_pool,
        &h_pool,
        4,
        &secrets[4],
        &recipient_4,
        b"claim_nonce_member_4",
        None,
    );
    client.claim(&pool_id, &recipient_4, &proof_4);
    assert_eq!(token.balance(&recipient_4), payout);
}

#[test]
fn test_selective_disclosure_elgamal_audit_and_tamper_detection() {
    let (env, contract_id, client, admin, token_id, token) = setup_env();
    let bls = env.crypto().bls12_381();
    let g = g1_gen(&env);

    // Compliance auditor keypair (a, A = a * G)
    let auditor_sk = scalar_from_seed(&env, b"dao_compliance_auditor", 42);
    let auditor_pk = bls.g1_mul(&g, &auditor_sk);

    let (secrets, ring) = make_ring(&env, 4, b"audited_ring");
    let payout = 25_0000000i128;

    let pool_id = client.create_pool(
        &admin,
        &String::from_str(&env, "Regulated DAO Grant Pool"),
        &token_id,
        &payout,
        &ring,
        &Some(auditor_pk),
    );
    client.fund_pool(&admin, &pool_id, &(payout * 2));

    let pool = client.get_pool(&pool_id).unwrap();
    let h_pool = client.pool_generator(&pool_id);
    let fresh_recipient = Address::generate(&env);

    // Cheating attempt: member #1 tries to encrypt member #0's public key in the ElGamal audit handle!
    let cheated_proof = build_proof(
        &env,
        &contract_id,
        &pool,
        &h_pool,
        1,
        &secrets[1],
        &fresh_recipient,
        b"cheat_audit",
        Some(ring.get(0).unwrap()),
    );
    let res_cheat = client.try_claim(&pool_id, &fresh_recipient, &cheated_proof);
    assert_eq!(res_cheat, Err(Ok(Error::InvalidZkProof)));

    // Honest audited proof by member #1
    let honest_proof = build_proof(
        &env,
        &contract_id,
        &pool,
        &h_pool,
        1,
        &secrets[1],
        &fresh_recipient,
        b"honest_audit",
        None,
    );
    let receipt = client.claim(&pool_id, &fresh_recipient, &honest_proof);
    assert_eq!(token.balance(&fresh_recipient), payout);

    // Verify auditor can selectively decrypt receipt (C1, C2) -> P_1 = C2 - a * C1
    let c1 = Bls12381G1Affine::from_bytes(receipt.audit_c1.unwrap());
    let c2 = Bls12381G1Affine::from_bytes(receipt.audit_c2.unwrap());
    let shared = bls.g1_mul(&c1, &auditor_sk);
    let decrypted_pk = bls.g1_add(&c2, &(-shared));
    assert_eq!(decrypted_pk, ring.get(1).unwrap());
}

#[test]
fn test_frontrunning_recipient_swap_and_outsider_forgeries_rejected() {
    let (env, contract_id, client, admin, token_id, _token) = setup_env();
    let (secrets, ring) = make_ring(&env, 3, b"security_ring");
    let payout = 10_0000000i128;

    let pool_id = client.create_pool(
        &admin,
        &String::from_str(&env, "Security Pool"),
        &token_id,
        &payout,
        &ring,
        &None,
    );
    client.fund_pool(&admin, &pool_id, &(payout * 2));

    let pool = client.get_pool(&pool_id).unwrap();
    let h_pool = client.pool_generator(&pool_id);
    let honest_recipient = Address::generate(&env);
    let attacker_recipient = Address::generate(&env);

    // Proof bound to honest_recipient cannot be redirected to attacker_recipient!
    let proof = build_proof(
        &env,
        &contract_id,
        &pool,
        &h_pool,
        0,
        &secrets[0],
        &honest_recipient,
        b"frontrun_test",
        None,
    );
    let res_hijack = client.try_claim(&pool_id, &attacker_recipient, &proof);
    assert_eq!(res_hijack, Err(Ok(Error::InvalidZkProof)));

    // Outsider who is NOT in the ring cannot forge a proof!
    let outsider_sk = scalar_from_seed(&env, b"outsider_attacker", 666);
    let forged = build_proof(
        &env,
        &contract_id,
        &pool,
        &h_pool,
        0,
        &outsider_sk,
        &attacker_recipient,
        b"forged_test",
        None,
    );
    let res_forge = client.try_claim(&pool_id, &attacker_recipient, &forged);
    assert_eq!(res_forge, Err(Ok(Error::InvalidZkProof)));

    // Non-canonical scalar (>= r) is rejected cleanly.
    let mut bad_proof = proof.clone();
    bad_proof
        .challenges
        .set(0, BytesN::from_array(&env, &[0xffu8; 32]));
    let res_noncanon = client.try_claim(&pool_id, &honest_recipient, &bad_proof);
    assert_eq!(res_noncanon, Err(Ok(Error::NonCanonicalScalar)));
}

#[test]
fn test_cross_pool_unlinkability_and_pool_close_refund() {
    let (env, contract_id, client, admin, token_id, token) = setup_env();
    let (secrets, ring) = make_ring(&env, 3, b"cross_pool_ring");
    let payout = 20_0000000i128;

    let pool_1 = client.create_pool(
        &admin,
        &String::from_str(&env, "Epoch 1"),
        &token_id,
        &payout,
        &ring,
        &None,
    );
    let pool_2 = client.create_pool(
        &admin,
        &String::from_str(&env, "Epoch 2"),
        &token_id,
        &payout,
        &ring,
        &None,
    );
    client.fund_pool(&admin, &pool_1, &(payout * 2));
    client.fund_pool(&admin, &pool_2, &payout);

    let h1 = client.pool_generator(&pool_1);
    let h2 = client.pool_generator(&pool_2);
    assert_ne!(h1, h2);

    let r1 = Address::generate(&env);
    let r2 = Address::generate(&env);

    let p1 = build_proof(
        &env,
        &contract_id,
        &client.get_pool(&pool_1).unwrap(),
        &h1,
        1,
        &secrets[1],
        &r1,
        b"epoch1",
        None,
    );
    let p2 = build_proof(
        &env,
        &contract_id,
        &client.get_pool(&pool_2).unwrap(),
        &h2,
        1,
        &secrets[1],
        &r2,
        b"epoch2",
        None,
    );

    // Same member produces completely different unlinkable nullifiers across pools!
    assert_ne!(p1.nullifier, p2.nullifier);

    client.claim(&pool_1, &r1, &p1);
    client.claim(&pool_2, &r2, &p2);
    assert_eq!(token.balance(&r1), payout);
    assert_eq!(token.balance(&r2), payout);

    // Admin closes pool_1 and receives the remaining unclaimed payout back.
    let admin_before = token.balance(&admin);
    let refunded = client.close_pool(&pool_1);
    assert_eq!(refunded, payout);
    assert_eq!(token.balance(&admin), admin_before + payout);
    assert!(!client.get_pool(&pool_1).unwrap().active);
}

#[test]
fn test_pool_validation_edge_cases() {
    let (env, _contract_id, client, admin, token_id, _token) = setup_env();
    let (_secrets, ring) = make_ring(&env, 2, b"edge_ring");

    // Duplicate ring member rejected
    let mut dup_ring = Vec::new(&env);
    dup_ring.push_back(ring.get(0).unwrap());
    dup_ring.push_back(ring.get(0).unwrap());
    let res_dup = client.try_create_pool(
        &admin,
        &String::from_str(&env, "Dup"),
        &token_id,
        &100,
        &dup_ring,
        &None,
    );
    assert_eq!(res_dup, Err(Ok(Error::DuplicateRingMember)));

    // Ring too small (< 2) rejected
    let mut tiny_ring = Vec::new(&env);
    tiny_ring.push_back(ring.get(0).unwrap());
    let res_tiny = client.try_create_pool(
        &admin,
        &String::from_str(&env, "Tiny"),
        &token_id,
        &100,
        &tiny_ring,
        &None,
    );
    assert_eq!(res_tiny, Err(Ok(Error::InvalidRingSize)));

    // Non-positive payout rejected
    let res_amt = client.try_create_pool(
        &admin,
        &String::from_str(&env, "Zero"),
        &token_id,
        &0,
        &ring,
        &None,
    );
    assert_eq!(res_amt, Err(Ok(Error::InvalidAmount)));
}
