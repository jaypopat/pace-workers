import { DurableObject } from "cloudflare:workers";
import { hex } from "./mole.ts";

export type LookupOutcome =
  | { status: "missing" }
  | { status: "match"; update: string }
  | { status: "conflict" };

export type RecordOutcome =
  | { status: "fresh"; update: string }
  | { status: "replay"; update: string }
  | { status: "conflict" };

export class Nullifiers extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // A new table name, so objects that already hold the digest-less `spent` table need no migration.
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS spent_v2 (k TEXT PRIMARY KEY, digest TEXT NOT NULL, update_b64 TEXT NOT NULL)",
    );
  }

  lookup(key: string, digest: string): LookupOutcome {
    const [row] = this.ctx.storage.sql
      .exec<{ digest: string; update_b64: string }>("SELECT digest, update_b64 FROM spent_v2 WHERE k = ?", key)
      .toArray();
    if (row === undefined) return { status: "missing" };
    return row.digest === digest ? { status: "match", update: row.update_b64 } : { status: "conflict" };
  }

  record(key: string, digest: string, update: string): RecordOutcome {
    const prior = this.lookup(key, digest);
    if (prior.status === "match") return { status: "replay", update: prior.update };
    if (prior.status === "conflict") return prior;
    this.ctx.storage.sql.exec("INSERT INTO spent_v2 (k, digest, update_b64) VALUES (?, ?, ?)", key, digest, update);
    return { status: "fresh", update };
  }
}

export function nullifierShard(env: Env, ctx: ExecutionContext, key: string) {
  const shardHexChars = Number(env.SHARD_HEX_CHARS);
  const namespace = ctx.exports.Nullifiers;
  return namespace.get(namespace.idFromName(`n-${key.slice(0, shardHexChars)}`));
}

/** The shard for a nullifier and its row key, which also names key_id so records under two keys never collide. */
export function nullifierSlot(env: Env, ctx: ExecutionContext, keyId: Uint8Array, nullifier: Uint8Array) {
  const nullifierHex = hex(nullifier);
  return { shard: nullifierShard(env, ctx, nullifierHex), key: `${hex(keyId)}:${nullifierHex}` };
}
