import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  rpc,
  scValToNative,
} from "@stellar/stellar-sdk";
import {
  runLiveSimulation,
  type DeploymentInfo,
  type SimEvent,
} from "./simulation.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(WEB_ROOT, "public");
const DEPLOYMENT_PATH = path.join(WEB_ROOT, "deployment.json");
const PORT = Number(process.env.PORT || 3081);

function loadDeployment(): DeploymentInfo {
  const raw = fs.readFileSync(DEPLOYMENT_PATH, "utf8");
  return JSON.parse(raw) as DeploymentInfo;
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

let simulationRunning = false;
let lastRunCompletedAt: string | null = null;
let totalSimulationsCompleted = 0;

// Dummy public key used only for read-only RPC simulation of view calls (never signed).
const READONLY_SOURCE = Keypair.random().publicKey();

async function fetchLiveChainMeta(deployment: DeploymentInfo): Promise<{
  rpcHealthy: boolean;
  latestLedger: number | null;
  protocolVersion: number | null;
  poolCount: number | null;
}> {
  try {
    const server = new rpc.Server(deployment.rpcUrl);
    const ledgerInfo = await server.getLatestLedger();

    let poolCount: number | null = null;
    try {
      const dummyAccount = {
        accountId: () => READONLY_SOURCE,
        sequenceNumber: () => "0",
        incrementSequenceNumber: () => {},
      };
      const contract = new Contract(deployment.contractId);
      const tx = new TransactionBuilder(dummyAccount as never, {
        fee: "100",
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(contract.call("get_pool_count"))
        .setTimeout(15)
        .build();
      const sim = await server.simulateTransaction(tx);
      if (!rpc.Api.isSimulationError(sim) && sim.result?.retval) {
        poolCount = Number(scValToNative(sim.result.retval));
      }
    } catch {
      // Optional view call; ignore transient errors
    }

    return {
      rpcHealthy: true,
      latestLedger: ledgerInfo.sequence,
      protocolVersion: Number(ledgerInfo.protocolVersion),
      poolCount,
    };
  } catch {
    return {
      rpcHealthy: false,
      latestLedger: null,
      protocolVersion: null,
      poolCount: null,
    };
  }
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(payload);
}

function serveStatic(
  reqPath: string,
  res: http.ServerResponse
): void {
  const cleanPath = reqPath === "/" ? "/index.html" : reqPath;
  const resolved = path.resolve(PUBLIC_DIR, "." + cleanPath);
  if (!resolved.startsWith(PUBLIC_DIR)) {
    sendJson(res, 403, { error: "Forbidden" });
    return;
  }

  fs.readFile(resolved, (err, content) => {
    if (err) {
      if (err.code === "ENOENT") {
        sendJson(res, 404, { error: "Not found" });
      } else {
        sendJson(res, 500, { error: "Failed to read static asset" });
      }
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
      "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=300",
    });
    res.end(content);
  });
}

const server = http.createServer(async (req, res) => {
  const method = req.method || "GET";
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;

  if (method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    });
    res.end();
    return;
  }

  if (method === "GET" && pathname === "/api/health") {
    sendJson(res, 200, { ok: true, service: "neon-zk", port: PORT });
    return;
  }

  if (method === "GET" && pathname === "/api/status") {
    try {
      const deployment = loadDeployment();
      const liveChain = await fetchLiveChainMeta(deployment);
      sendJson(res, 200, {
        ok: true,
        protocol: "NeonZK",
        tagline:
          "Zero-Knowledge Confidential Bounty & Selective-Disclosure Payout Protocol on Stellar Soroban",
        cryptoPrimitive:
          "BLS12-381 1-of-N Linkable Chaum-Pedersen CDS OR-Proof + Verifiable ElGamal Audit (Native Soroban CAP-0059)",
        trustedSetup: false,
        simulationRunning,
        lastRunCompletedAt,
        totalSimulationsCompleted,
        deployment,
        explorerUrls: {
          contract: `https://stellar.expert/explorer/testnet/contract/${deployment.contractId}`,
          xlmSac: `https://stellar.expert/explorer/testnet/contract/${deployment.xlmSacId}`,
        },
        liveChain,
      });
    } catch (err) {
      sendJson(res, 500, {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to load status",
      });
    }
    return;
  }

  if (method === "POST" && pathname === "/api/simulate") {
    if (simulationRunning) {
      sendJson(res, 429, {
        error:
          "A live Stellar Testnet ZK simulation is already in progress. Please wait for the current run to finish.",
        code: "SIMULATION_IN_PROGRESS",
      });
      return;
    }

    let deployment: DeploymentInfo;
    try {
      deployment = loadDeployment();
    } catch (err) {
      sendJson(res, 500, {
        error: err instanceof Error ? err.message : "Missing deployment.json",
      });
      return;
    }

    simulationRunning = true;
    res.writeHead(200, {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
      "Access-Control-Allow-Origin": "*",
    });

    const emit = (ev: Omit<SimEvent, "timestamp">) => {
      if (res.writableEnded) return;
      const full: SimEvent = {
        ...ev,
        timestamp: new Date().toISOString(),
      };
      res.write(JSON.stringify(full) + "\n");
    };

    try {
      await runLiveSimulation(deployment, emit);
      totalSimulationsCompleted += 1;
      lastRunCompletedAt = new Date().toISOString();
    } catch (err) {
      emit({
        type: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      simulationRunning = false;
      if (!res.writableEnded) {
        res.end();
      }
    }
    return;
  }

  if (method === "GET") {
    serveStatic(pathname, res);
    return;
  }

  sendJson(res, 405, { error: "Method not allowed" });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[NeonZK] Web server listening on http://0.0.0.0:${PORT}`);
});
