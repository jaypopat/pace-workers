import { DurableObject } from "cloudflare:workers";

export type NullifierRecord = { fresh: boolean; update: string };

export class Nullifiers extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS spent (k TEXT PRIMARY KEY, update_b64 TEXT NOT NULL)");
  }

  record(key: string, update: string): NullifierRecord {
    const prior = this.lookup(key);
    if (prior !== null) return { fresh: false, update: prior };
    this.ctx.storage.sql.exec("INSERT INTO spent (k, update_b64) VALUES (?, ?)", key, update);
    return { fresh: true, update };
  }

  lookup(key: string): string | null {
    const rows = this.ctx.storage.sql.exec<{ update_b64: string }>(
      "SELECT update_b64 FROM spent WHERE k = ?",
      key,
    );
    return rows.toArray()[0]?.update_b64 ?? null;
  }
}

export function nullifierShard(env: Env, ctx: ExecutionContext, key: string) {
  const shardHexChars = Number(env.SHARD_HEX_CHARS);
  const namespace = ctx.exports.Nullifiers;
  return namespace.get(namespace.idFromName(`n-${key.slice(0, shardHexChars)}`));
}
