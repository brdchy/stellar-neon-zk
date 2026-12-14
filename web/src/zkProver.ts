import crypto from "node:crypto";
import { bls12_381 } from "@noble/curves/bls12-381.js";

export const BLS12_381_FR_ORDER =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

export const POOL_GEN_DST = Buffer.from(
  "NEONZK_BLS12381G1_XMD:SHA-256_SSWU_RO_",
  "utf8"
);
export const POOL_GEN_PREFIX = Buffer.from("NEONZK_POOL_GEN_V1:", "utf8");
export const TRANSCRIPT_DOMAIN = Buffer.from("NEONZK_CDS_OR_V1", "utf8");

export type G1Point = typeof bls12_381.G1.Point.BASE;

const G1 = bls12_381.G1.Point;
export const G1_GENERATOR: G1Point = G1.BASE;

export function modR(v: bigint): bigint {
  const m = v % BLS12_381_FR_ORDER;
  return m >= 0n ? m : m + BLS12_381_FR_ORDER;
}

export function randomScalar(): bigint {
  for (;;) {
    const raw = crypto.randomBytes(32);
    const val = modR(BigInt("0x" + raw.toString("hex")));
    if (val !== 0n) return val;
  }
}

export function scalarToBytes32(s: bigint): Buffer {
  const hex = modR(s).toString(16).padStart(64, "0");
  return Buffer.from(hex, "hex");
}

export function bytesToScalarModR(buf: Uint8Array): bigint {
  return modR(BigInt("0x" + Buffer.from(buf).toString("hex")));
}

export function u64ToBeBytes(val: bigint): Buffer {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(val);
  return buf;
}

export function g1ToBytes96(point: G1Point): Buffer {
  if (point.equals(G1.ZERO)) {
    const inf = Buffer.alloc(96, 0);
    inf[0] = 0x40;
    return inf;
  }
  const { x, y } = point.toAffine();
  const xHex = x.toString(16).padStart(96, "0");
  const yHex = y.toString(16).padStart(96, "0");
  return Buffer.concat([Buffer.from(xHex, "hex"), Buffer.from(yHex, "hex")]);
}

export function bytes96ToG1(buf: Uint8Array): G1Point {
  if (buf.length !== 96) {
    throw new Error(`Expected 96-byte uncompressed G1 point, got ${buf.length}`);
  }
  if ((buf[0] & 0x40) !== 0) {
    return G1.ZERO;
  }
  const x = BigInt("0x" + Buffer.from(buf.subarray(0, 48)).toString("hex"));
  const y = BigInt("0x" + Buffer.from(buf.subarray(48, 96)).toString("hex"));
  return G1.fromAffine({ x, y });
}

export function sha256(chunks: Uint8Array[]): Buffer {
  const h = crypto.createHash("sha256");
  for (const c of chunks) h.update(c);
  return h.digest();
}

export function computeRingRoot(ring: G1Point[]): Buffer {
  return sha256(ring.map(g1ToBytes96));
}

export function derivePoolGenerator(
  contractId: string,
  poolId: bigint
): G1Point {
  const msg = Buffer.concat([
    POOL_GEN_PREFIX,
    Buffer.from(contractId, "utf8"),
    u64ToBeBytes(poolId),
  ]);
  return bls12_381.G1.hashToCurve(msg, { DST: POOL_GEN_DST }) as G1Point;
}

export interface ContributorIdentity {
  alias: string;
  secretKey: bigint;
  publicKey: G1Point;
  publicKeyBytes: Buffer;
  publicKeyHex: string;
}

export function generateContributorIdentity(alias: string): ContributorIdentity {
  const secretKey = randomScalar();
  const publicKey = G1_GENERATOR.multiply(secretKey);
  const publicKeyBytes = g1ToBytes96(publicKey);
  return {
    alias,
    secretKey,
    publicKey,
    publicKeyBytes,
    publicKeyHex: publicKeyBytes.toString("hex"),
  };
}

export interface GeneratedClaimProof {
  nullifier: Buffer;
  nullifierPoint: G1Point;
  challenges: Buffer[];
  responses: Buffer[];
  auditC1: Buffer | null;
  auditC2: Buffer | null;
  auditResponses: Buffer[];
  proofSizeBytes: number;
  generationTimeMs: number;
  fiatShamirChallengeHex: string;
}

export function generateClaimProof(params: {
  contractId: string;
  poolId: bigint;
  ring: G1Point[];
  secretIndex: number;
  secretKey: bigint;
  recipientAddress: string;
  auditorPk?: G1Point | null;
}): GeneratedClaimProof {
  const t0 = performance.now();
  const {
    contractId,
    poolId,
    ring,
    secretIndex,
    secretKey,
    recipientAddress,
    auditorPk = null,
  } = params;

  const n = ring.length;
  if (secretIndex < 0 || secretIndex >= n) {
    throw new Error(`Invalid secretIndex ${secretIndex} for ring size ${n}`);
  }

  const hPool = derivePoolGenerator(contractId, poolId);
  const ringRoot = computeRingRoot(ring);
  const nullifierPoint = hPool.multiply(secretKey);
  const nullifier = g1ToBytes96(nullifierPoint);

  let auditR: bigint | null = null;
  let auditC1Point: G1Point | null = null;
  let auditC2Point: G1Point | null = null;
  let auditC1: Buffer | null = null;
  let auditC2: Buffer | null = null;

  if (auditorPk) {
    auditR = randomScalar();
    auditC1Point = G1_GENERATOR.multiply(auditR);
    auditC2Point = ring[secretIndex].add(auditorPk.multiply(auditR));
    auditC1 = g1ToBytes96(auditC1Point);
    auditC2 = g1ToBytes96(auditC2Point);
  }

  const w = randomScalar();
  const u = randomScalar();

  const challenges: bigint[] = new Array(n).fill(0n);
  const responses: bigint[] = new Array(n).fill(0n);
  const auditResponses: bigint[] = auditorPk ? new Array(n).fill(0n) : [];

  const transcriptParts: Uint8Array[] = [
    TRANSCRIPT_DOMAIN,
    Buffer.from(contractId, "utf8"),
    u64ToBeBytes(poolId),
    Buffer.from(recipientAddress, "utf8"),
    ringRoot,
    nullifier,
  ];

  if (auditorPk && auditC1 && auditC2) {
    transcriptParts.push(
      Buffer.from([1]),
      g1ToBytes96(auditorPk),
      auditC1,
      auditC2
    );
  } else {
    transcriptParts.push(Buffer.from([0]));
  }

  let simCSum = 0n;

  for (let i = 0; i < n; i++) {
    const pI = ring[i];
    if (i === secretIndex) {
      const aK = G1_GENERATOR.multiply(w);
      const bK = hPool.multiply(w);
      transcriptParts.push(g1ToBytes96(aK), g1ToBytes96(bK));

      if (auditorPk) {
        const eK = G1_GENERATOR.multiply(u);
        const fK = auditorPk.multiply(u);
        transcriptParts.push(g1ToBytes96(eK), g1ToBytes96(fK));
      }
    } else {
      const cI = randomScalar();
      const sI = randomScalar();
      simCSum = modR(simCSum + cI);

      const aI = G1_GENERATOR.multiply(sI).subtract(pI.multiply(cI));
      const bI = hPool.multiply(sI).subtract(nullifierPoint.multiply(cI));
      transcriptParts.push(g1ToBytes96(aI), g1ToBytes96(bI));

      challenges[i] = cI;
      responses[i] = sI;

      if (auditorPk && auditC1Point && auditC2Point) {
        const tI = randomScalar();
        const eI = G1_GENERATOR.multiply(tI).subtract(
          auditC1Point.multiply(cI)
        );
        const c2MinusPi = auditC2Point.subtract(pI);
        const fI = auditorPk
          .multiply(tI)
          .subtract(c2MinusPi.equals(G1.ZERO) ? G1.ZERO : c2MinusPi.multiply(cI));
        transcriptParts.push(g1ToBytes96(eI), g1ToBytes96(fI));
        auditResponses[i] = tI;
      }
    }
  }

  const digest = sha256(transcriptParts);
  const cTotal = bytesToScalarModR(digest);
  const cK = modR(cTotal - simCSum);
  const sK = modR(w + modR(cK * secretKey));

  challenges[secretIndex] = cK;
  responses[secretIndex] = sK;

  if (auditorPk && auditR !== null) {
    auditResponses[secretIndex] = modR(u + modR(cK * auditR));
  }

  const challengesBuf = challenges.map(scalarToBytes32);
  const responsesBuf = responses.map(scalarToBytes32);
  const auditResponsesBuf = auditResponses.map(scalarToBytes32);

  const proofSizeBytes =
    96 +
    challengesBuf.length * 32 +
    responsesBuf.length * 32 +
    (auditC1 ? 96 : 0) +
    (auditC2 ? 96 : 0) +
    auditResponsesBuf.length * 32;

  return {
    nullifier,
    nullifierPoint,
    challenges: challengesBuf,
    responses: responsesBuf,
    auditC1,
    auditC2,
    auditResponses: auditResponsesBuf,
    proofSizeBytes,
    generationTimeMs: Math.round((performance.now() - t0) * 10) / 10,
    fiatShamirChallengeHex: scalarToBytes32(cTotal).toString("hex"),
  };
}

export function decryptAuditHandle(
  auditorSk: bigint,
  auditC1Bytes: Uint8Array,
  auditC2Bytes: Uint8Array
): Buffer {
  const c1 = bytes96ToG1(auditC1Bytes);
  const c2 = bytes96ToG1(auditC2Bytes);
  const shared = c1.multiply(auditorSk);
  const revealed = c2.subtract(shared);
  return g1ToBytes96(revealed);
}
