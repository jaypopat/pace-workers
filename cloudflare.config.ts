import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "pace-moderator",
    compatibilityDate: "2026-11-29",
    entrypoint,
    domains: ["pace.jaypopat.me"],
    observability: { enabled: true },
    assets: { notFoundHandling: "none" },
    env: {
      MOLE_SEED: bindings.secret(),
      SHARD_HEX_CHARS: bindings.text("0"),
    },
    exports: {
      Nullifiers: exports.durableObject({ storage: "sqlite" }),
    },
  },
});
