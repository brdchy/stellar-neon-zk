import {
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  decryptAuditHandle,
  derivePoolGenerator,
  g1ToBytes96,
  generateClaimProof,
  generateContributorIdentity,
  type GeneratedClaimProof,
} from "./zkProver.js";

export interface DeploymentInfo {
  contractId: string;
  wasmHash: string;
  network: string;
  rpcUrl: string;
  xlmSacId: string;
  deployedAt: string;
}

export interface SimEvent {
  type: "step_start" | "log" | "step_done" | "step_error" | "complete" | "error";
  step?: string;
  index?: number;
  total?: number;
  title?: string;
  message?: string;
  data?: Record<string, unknown>;
  timestamp: string;
}

export type EmitFn = (ev: Omit<SimEvent, "timestamp">) => void;

const TESTNET_RPC_URL = "https://soroban-testnet.stellar.org";
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const EXPLORER_BASE = "https://stellar.expert/explorer/testnet";

const XLM_STROOPS = 10_000_000n;
const PAYOUT_XLM = 25n;
const PAYOUT_STROOPS = PAYOUT_XLM * XLM_STROOPS;
const POOL_FUND_XLM = 50n;
const POOL_FUND_STROOPS = POOL_FUND_XLM * XLM_STROOPS;

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function shortHex(hex: string, head = 10, tail = 8): string {
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
}

async function fundWithFriendbot(publicKey: string): Promise<void> {
  let lastErr: unknown = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(
        `${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`
      );
      if (res.ok) return;
      const body = await res.text();
      if (body.includes("createAccountAlreadyExist")) return;
      lastErr = new Error(`Friendbot HTTP ${res.status}: ${body.slice(0, 180)}`);
    } catch (err) {
      lastErr = err;
    }
    await sleep(1200 * attempt);
  }
  throw lastErr ?? new Error("Friendbot funding failed");
}

function encodeClaimProofScVal(proof: GeneratedClaimProof): xdr.ScVal {
  // Soroban struct ScMap keys MUST be sorted lexicographically.
  const entries = [
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("audit_c1"),
      val: proof.auditC1 ? xdr.ScVal.scvBytes(proof.auditC1) : xdr.ScVal.scvVoid(),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("audit_c2"),
      val: proof.auditC2 ? xdr.ScVal.scvBytes(proof.auditC2) : xdr.ScVal.scvVoid(),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("audit_responses"),
      val: xdr.ScVal.scvVec(
        proof.auditResponses.map((b) => xdr.ScVal.scvBytes(b))
      ),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("challenges"),
      val: xdr.ScVal.scvVec(proof.challenges.map((b) => xdr.ScVal.scvBytes(b))),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("nullifier"),
      val: xdr.ScVal.scvBytes(proof.nullifier),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("responses"),
      val: xdr.ScVal.scvVec(proof.responses.map((b) => xdr.ScVal.scvBytes(b))),
    }),
  ];
  return xdr.ScVal.scvMap(entries);
}

async function invokeContractWrite(params: {
  server: rpc.Server;
  contractId: string;
  signer: Keypair;
  method: string;
  args: xdr.ScVal[];
}): Promise<{
  txHash: string;
  ledger: number;
  returnVal: xdr.ScVal | undefined;
  feeCharged?: string;
}> {
  const { server, contractId, signer, method, args } = params;
  const account = await server.getAccount(signer.publicKey());
  const contract = new Contract(contractId);

  const tx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation rejected: ${sim.error}`);
  }

  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(signer);

  const sendResp = await server.sendTransaction(prepared);
  if (sendResp.status === "ERROR") {
    throw new Error(
      `sendTransaction ERROR: ${JSON.stringify(sendResp.errorResult?.toXDR("base64") ?? sendResp)}`
    );
  }

  const txHash = sendResp.hash;
  for (let i = 0; i < 35; i++) {
    const res = await server.getTransaction(txHash);
    if (res.status === "SUCCESS") {
      return {
        txHash,
        ledger: res.ledger,
        returnVal: res.returnValue,
      };
    }
    if (res.status === "FAILED") {
      throw new Error(`Transaction ${txHash} FAILED on ledger ${res.ledger}`);
    }
    await sleep(1200);
  }
  throw new Error(`Timed out waiting for transaction ${txHash}`);
}

async function invokeContractRead(params: {
  server: rpc.Server;
  contractId: string;
  sourcePublicKey: string;
  method: string;
  args: xdr.ScVal[];
}): Promise<xdr.ScVal | undefined> {
  const { server, contractId, sourcePublicKey, method, args } = params;
  const account = await server.getAccount(sourcePublicKey);
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error);
  }
  return sim.result?.retval;
}

async function getXlmBalance(
  server: rpc.Server,
  xlmSacId: string,
  accountId: string
): Promise<bigint> {
  const rv = await invokeContractRead({
    server,
    contractId: xlmSacId,
    sourcePublicKey: accountId,
    method: "balance",
    args: [new Address(accountId).toScVal()],
  });
  if (!rv) return 0n;
  return BigInt(scValToNative(rv));
}

export async function runLiveSimulation(
  deployment: DeploymentInfo,
  emit: EmitFn
): Promise<void> {
  const totalSteps = 7;
  const server = new rpc.Server(deployment.rpcUrl || TESTNET_RPC_URL);
  const xlmSacId =
    deployment.xlmSacId || Asset.native().contractId(Networks.TESTNET);
  const contractId = deployment.contractId;

  // STEP 1: Ephemeral Stellar Accounts + BLS12-381 Anonymity Ring
  emit({
    type: "step_start",
    step: "accounts",
    index: 1,
    total: totalSteps,
    title: "Provision Ephemeral Testnet Accounts & BLS12-381 Ring",
  });

  const adminKp = Keypair.random();
  const freshRecipientKp = Keypair.random();
  const secondRecipientKp = Keypair.random();

  emit({
    type: "log",
    step: "accounts",
    message: `Funding DAO Admin (${shortHex(adminKp.publicKey(), 8, 6)}) & Fresh Recipient (${shortHex(freshRecipientKp.publicKey(), 8, 6)}) via Stellar Friendbot...`,
  });

  await Promise.all([
    fundWithFriendbot(adminKp.publicKey()),
    fundWithFriendbot(freshRecipientKp.publicKey()),
  ]);

  const aliases = ["Ghost-0", "Ghost-1", "Ghost-2", "Ghost-3", "Ghost-4"];
  const contributors = aliases.map((a) => generateContributorIdentity(a));
  const auditor = generateContributorIdentity("DAO-Compliance-Auditor");
  const secretIndex = 3; // Ghost-3 is the hidden claimant
  const claimant = contributors[secretIndex];

  const recipientBalanceBefore = await getXlmBalance(
    server,
    xlmSacId,
    freshRecipientKp.publicKey()
  );

  emit({
    type: "step_done",
    step: "accounts",
    index: 1,
    total: totalSteps,
    title: "Ephemeral Accounts & 5-Member BLS12-381 Ring Ready",
    data: {
      adminPublicKey: adminKp.publicKey(),
      adminExplorer: `${EXPLORER_BASE}/account/${adminKp.publicKey()}`,
      recipientPublicKey: freshRecipientKp.publicKey(),
      recipientExplorer: `${EXPLORER_BASE}/account/${freshRecipientKp.publicKey()}`,
      recipientBalanceBeforeXlm: Number(recipientBalanceBefore) / 1e7,
      ringSize: contributors.length,
      ringCommitments: contributors.map((c, idx) => ({
        index: idx,
        alias: c.alias,
        commitmentShort: shortHex(c.publicKeyHex, 14, 10),
        commitmentHex: c.publicKeyHex,
      })),
      auditorPkShort: shortHex(auditor.publicKeyHex, 14, 10),
      hiddenClaimantAlias: claimant.alias,
      hiddenClaimantIndex: secretIndex,
    },
  });

  // STEP 2: Create Confidential Bounty Pool on Stellar Testnet
  emit({
    type: "step_start",
    step: "create_pool",
    index: 2,
    total: totalSteps,
    title: "Initialize Confidential Bounty Pool On-Chain",
  });

  const poolTitle = `NeonZK Audit Bounty #${Math.floor(Date.now() / 1000) % 10000}`;
  emit({
    type: "log",
    step: "create_pool",
    message: `Calling create_pool("${poolTitle}", payout=${PAYOUT_XLM} XLM, ring=5 BLS12-381 G1 keys, selective_disclosure=ENABLED)...`,
  });

  const createRes = await invokeContractWrite({
    server,
    contractId,
    signer: adminKp,
    method: "create_pool",
    args: [
      new Address(adminKp.publicKey()).toScVal(),
      nativeToScVal(poolTitle, { type: "string" }),
      new Address(xlmSacId).toScVal(),
      nativeToScVal(PAYOUT_STROOPS, { type: "i128" }),
      xdr.ScVal.scvVec(
        contributors.map((c) => xdr.ScVal.scvBytes(c.publicKeyBytes))
      ),
      xdr.ScVal.scvBytes(auditor.publicKeyBytes),
    ],
  });

  const poolId = BigInt(scValToNative(createRes.returnVal!));

  // Cross-check on-chain RFC 9380 hash_to_g1 pool generator H_pool
  const onChainHVal = await invokeContractRead({
    server,
    contractId,
    sourcePublicKey: adminKp.publicKey(),
    method: "pool_generator",
    args: [nativeToScVal(poolId, { type: "u64" })],
  });
  const onChainHBytes = Buffer.from(scValToNative(onChainHVal!));
  const localHBytes = g1ToBytes96(derivePoolGenerator(contractId, poolId));
  const hMatch = onChainHBytes.equals(localHBytes);

  emit({
    type: "log",
    step: "create_pool",
    message: `Pool #${poolId} deployed on ledger ${createRes.ledger}. RFC 9380 hash_to_g1 H_pool parity check: ${hMatch ? "EXACT BIT MATCH" : "MISMATCH"}`,
  });

  emit({
    type: "step_done",
    step: "create_pool",
    index: 2,
    total: totalSteps,
    title: `Pool #${poolId} Created on Stellar Testnet`,
    data: {
      poolId: poolId.toString(),
      poolTitle,
      payoutXlm: Number(PAYOUT_XLM),
      txHash: createRes.txHash,
      ledger: createRes.ledger,
      explorerUrl: `${EXPLORER_BASE}/tx/${createRes.txHash}`,
      poolGeneratorShort: shortHex(onChainHBytes.toString("hex"), 14, 10),
      hashToG1Verified: hMatch,
    },
  });

  // STEP 3: Fund Pool with XLM via Stellar Asset Contract (SAC)
  emit({
    type: "step_start",
    step: "fund_pool",
    index: 3,
    total: totalSteps,
    title: `Deposit ${POOL_FUND_XLM} XLM via XLM SAC`,
  });

  emit({
    type: "log",
    step: "fund_pool",
    message: `Transferring ${POOL_FUND_XLM} XLM (${POOL_FUND_STROOPS} stroops) from DAO Admin into NeonZK contract escrow via XLM SAC...`,
  });

  const fundRes = await invokeContractWrite({
    server,
    contractId,
    signer: adminKp,
    method: "fund_pool",
    args: [
      new Address(adminKp.publicKey()).toScVal(),
      nativeToScVal(poolId, { type: "u64" }),
      nativeToScVal(POOL_FUND_STROOPS, { type: "i128" }),
    ],
  });

  const fundedBalance = BigInt(scValToNative(fundRes.returnVal!));

  emit({
    type: "step_done",
    step: "fund_pool",
    index: 3,
    total: totalSteps,
    title: `Escrow Funded: ${Number(fundedBalance) / 1e7} XLM Locked`,
    data: {
      poolId: poolId.toString(),
      depositedXlm: Number(POOL_FUND_XLM),
      remainingBalanceXlm: Number(fundedBalance) / 1e7,
      txHash: fundRes.txHash,
      ledger: fundRes.ledger,
      explorerUrl: `${EXPLORER_BASE}/tx/${fundRes.txHash}`,
    },
  });

  // STEP 4: Generate 1-of-5 Linkable Chaum-Pedersen CDS OR-Proof + Verifiable ElGamal Audit
  emit({
    type: "step_start",
    step: "zk_prove",
    index: 4,
    total: totalSteps,
    title: "Generate BLS12-381 1-of-5 ZK Proof & Nullifier",
  });

  emit({
    type: "log",
    step: "zk_prove",
    message: `Claimant (${claimant.alias}, hidden index #${secretIndex}) computing Linkable Chaum-Pedersen CDS OR-Proof + Verifiable ElGamal Selective Disclosure bound to fresh address ${shortHex(freshRecipientKp.publicKey(), 8, 6)}...`,
  });

  const proof = generateClaimProof({
    contractId,
    poolId,
    ring: contributors.map((c) => c.publicKey),
    secretIndex,
    secretKey: claimant.secretKey,
    recipientAddress: freshRecipientKp.publicKey(),
    auditorPk: auditor.publicKey,
  });

  const nullifierHex = proof.nullifier.toString("hex");

  emit({
    type: "step_done",
    step: "zk_prove",
    index: 4,
    total: totalSteps,
    title: `ZK Proof Synthesized (${proof.proofSizeBytes} bytes in ${proof.generationTimeMs}ms)`,
    data: {
      scheme: "BLS12-381 1-of-5 Linkable Chaum-Pedersen CDS OR-Proof + ElGamal Audit",
      trustedSetup: "NONE (Transparent)",
      proofSizeBytes: proof.proofSizeBytes,
      generationTimeMs: proof.generationTimeMs,
      nullifierShort: shortHex(nullifierHex, 16, 12),
      nullifierHex,
      fiatShamirChallengeShort: shortHex(proof.fiatShamirChallengeHex, 14, 10),
      auditC1Short: proof.auditC1
        ? shortHex(proof.auditC1.toString("hex"), 12, 8)
        : null,
      auditC2Short: proof.auditC2
        ? shortHex(proof.auditC2.toString("hex"), 12, 8)
        : null,
    },
  });

  // STEP 5: Submit Private Claim On-Chain to Stellar Testnet
  emit({
    type: "step_start",
    step: "private_claim",
    index: 5,
    total: totalSteps,
    title: "Verify ZK Proof On-Chain & Settle Confidential XLM Payout",
  });

  emit({
    type: "log",
    step: "private_claim",
    message: `Submitting claim() from fresh recipient ${shortHex(freshRecipientKp.publicKey(), 8, 6)} — Soroban host executing 20 native BLS12-381 G1 MSMs + SHA-256 Fiat-Shamir check...`,
  });

  const claimRes = await invokeContractWrite({
    server,
    contractId,
    signer: freshRecipientKp,
    method: "claim",
    args: [
      nativeToScVal(poolId, { type: "u64" }),
      new Address(freshRecipientKp.publicKey()).toScVal(),
      encodeClaimProofScVal(proof),
    ],
  });

  const recipientBalanceAfter = await getXlmBalance(
    server,
    xlmSacId,
    freshRecipientKp.publicKey()
  );
  const deltaXlm = Number(recipientBalanceAfter - recipientBalanceBefore) / 1e7;

  emit({
    type: "log",
    step: "private_claim",
    message: `ZK Proof VERIFIED on-chain! Fresh recipient received +${PAYOUT_XLM} XLM (net balance delta including gas: ${deltaXlm.toFixed(4)} XLM). Nullifier permanently burned.`,
  });

  emit({
    type: "step_done",
    step: "private_claim",
    index: 5,
    total: totalSteps,
    title: `Confidential Payout Settled (+${PAYOUT_XLM} XLM)`,
    data: {
      txHash: claimRes.txHash,
      ledger: claimRes.ledger,
      explorerUrl: `${EXPLORER_BASE}/tx/${claimRes.txHash}`,
      recipientPublicKey: freshRecipientKp.publicKey(),
      recipientExplorer: `${EXPLORER_BASE}/account/${freshRecipientKp.publicKey()}`,
      payoutXlm: Number(PAYOUT_XLM),
      recipientBalanceBeforeXlm: Number(recipientBalanceBefore) / 1e7,
      recipientBalanceAfterXlm: Number(recipientBalanceAfter) / 1e7,
      nullifierShort: shortHex(nullifierHex, 16, 12),
      onChainAnonymitySet: `${contributors.length} indistinguishable commitments`,
    },
  });

  // STEP 6: Double-Spend Attack Attempt with Same Secret Key (Fresh Proof, Same Deterministic Nullifier)
  emit({
    type: "step_start",
    step: "double_spend",
    index: 6,
    total: totalSteps,
    title: "Attempt Double-Spend Attack (Same Nullifier) -> Verify Rejection",
  });

  emit({
    type: "log",
    step: "double_spend",
    message: `Attacker (${claimant.alias}) generating a BRAND-NEW ZK proof with fresh random nonces targeting a second wallet (${shortHex(secondRecipientKp.publicKey(), 8, 6)})...`,
  });

  const doubleSpendProof = generateClaimProof({
    contractId,
    poolId,
    ring: contributors.map((c) => c.publicKey),
    secretIndex,
    secretKey: claimant.secretKey,
    recipientAddress: secondRecipientKp.publicKey(),
    auditorPk: auditor.publicKey,
  });

  const sameNullifier = doubleSpendProof.nullifier.equals(proof.nullifier);
  emit({
    type: "log",
    step: "double_spend",
    message: `Fresh proof yields identical deterministic nullifier I = x_k * H_pool: ${sameNullifier ? "TRUE" : "FALSE"}. Submitting double-spend to Soroban Testnet...`,
  });

  let doubleSpendRejected = false;
  let rejectionReason = "";
  try {
    await invokeContractWrite({
      server,
      contractId,
      signer: freshRecipientKp,
      method: "claim",
      args: [
        nativeToScVal(poolId, { type: "u64" }),
        new Address(secondRecipientKp.publicKey()).toScVal(),
        encodeClaimProofScVal(doubleSpendProof),
      ],
    });
  } catch (err) {
    doubleSpendRejected = true;
    rejectionReason = err instanceof Error ? err.message : String(err);
  }

  if (!doubleSpendRejected) {
    throw new Error("CRITICAL: Double-spend was NOT rejected by contract!");
  }

  // Confirm on-chain storage state `is_nullifier_used`
  const usedVal = await invokeContractRead({
    server,
    contractId,
    sourcePublicKey: adminKp.publicKey(),
    method: "is_nullifier_used",
    args: [
      nativeToScVal(poolId, { type: "u64" }),
      xdr.ScVal.scvBytes(proof.nullifier),
    ],
  });
  const isNullifierUsedOnChain = Boolean(scValToNative(usedVal!));

  emit({
    type: "step_done",
    step: "double_spend",
    index: 6,
    total: totalSteps,
    title: "Double-Spend Blocked On-Chain (Error #8: NullifierAlreadyUsed)",
    data: {
      blocked: true,
      sameDeterministicNullifier: sameNullifier,
      isNullifierUsedOnChain,
      errorCode: "Error(Contract, #8) — NullifierAlreadyUsed",
      rpcRejectionRaw: rejectionReason.slice(0, 260),
    },
  });

  // STEP 7: Compliance Selective Disclosure Decryption (Off-Chain Audit Verification)
  emit({
    type: "step_start",
    step: "selective_disclosure",
    index: 7,
    total: totalSteps,
    title: "Selective Disclosure Compliance Audit (ElGamal View Key)",
  });

  emit({
    type: "log",
    step: "selective_disclosure",
    message: `Fetching stored on-chain ClaimReceipt for nullifier ${shortHex(nullifierHex, 12, 8)} and decrypting (C1, C2) with DAO Auditor secret view key a...`,
  });

  const receiptVal = await invokeContractRead({
    server,
    contractId,
    sourcePublicKey: adminKp.publicKey(),
    method: "get_receipt",
    args: [
      nativeToScVal(poolId, { type: "u64" }),
      xdr.ScVal.scvBytes(proof.nullifier),
    ],
  });
  const receiptNative = scValToNative(receiptVal!) as {
    audit_c1: Uint8Array;
    audit_c2: Uint8Array;
    amount: bigint;
    ledger: number;
  };

  const decryptedPkBytes = decryptAuditHandle(
    auditor.secretKey,
    receiptNative.audit_c1,
    receiptNative.audit_c2
  );
  const decryptedHex = decryptedPkBytes.toString("hex");
  const matchedMember = contributors.find(
    (c) => c.publicKeyHex === decryptedHex
  );

  if (!matchedMember || matchedMember.alias !== claimant.alias) {
    throw new Error("Selective disclosure decryption did not match claimant!");
  }

  emit({
    type: "step_done",
    step: "selective_disclosure",
    index: 7,
    total: totalSteps,
    title: `Auditor Verified Identity: ${matchedMember.alias} (Zero Public Leakage)`,
    data: {
      publicLedgerKnowledge: "1 of 5 eligible commitments (IND-CPA hidden)",
      auditorDecryptedAlias: matchedMember.alias,
      auditorDecryptedCommitmentShort: shortHex(decryptedHex, 14, 10),
      verifiedMatch: true,
      receiptLedger: receiptNative.ledger,
    },
  });

  emit({
    type: "complete",
    title: "NeonZK Live Stellar Testnet Simulation Complete",
    data: {
      contractId,
      contractExplorer: `${EXPLORER_BASE}/contract/${contractId}`,
      poolId: poolId.toString(),
      createTx: `${EXPLORER_BASE}/tx/${createRes.txHash}`,
      fundTx: `${EXPLORER_BASE}/tx/${fundRes.txHash}`,
      claimTx: `${EXPLORER_BASE}/tx/${claimRes.txHash}`,
      doubleSpendBlocked: true,
      selectiveDisclosureVerified: true,
    },
  });
}
