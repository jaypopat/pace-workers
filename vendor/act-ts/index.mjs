import { invertCt, mod } from "@noble/curves/abstract/modular.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { LinearRelation, P256, deriveSessionId, deserializeElement, deserializeScalar, mulMany, proveCompact, registerFixedBase, verifyCompact } from "sigma-proofs";
import { expand_message_xmd } from "@noble/curves/abstract/hash-to-curve.js";
import { p256, p256_hasher } from "@noble/curves/nist.js";
import { bytesToNumberBE, numberToBytesBE } from "@noble/curves/utils.js";
// src/errors.ts
var ACTError = class extends Error {
	name = "ACTError";
	code;
	constructor(code, message) {
		super(`${code}: ${message}`);
		this.code = code;
	}
};
// src/group.ts
/**
* The P-256 group of EC-IHAT (draft-ladd-mole-ec-ihat-00, Sections 3.1,
* 4.2-4.4 and 7.1), instantiated with an EC-ACT protocol context.
*/
const Point = p256.Point;
/** Group order p. */
const ORDER = Point.Fn.ORDER;
/** Nh: the SHA-256 output length. */
const NH = 32;
/** s_in_bytes of SHA-256. */
const BLOCK = 64;
const i2osp = (value, length) => numberToBytesBE(value, length);
/** U16Prefixed(value). */
function u16Prefixed(value) {
	if (value.length > 65535) throw new ACTError("Value", "byte string longer than 2^16 - 1");
	return concatBytes(i2osp(value.length, 2), value);
}
const xmd = (msg, dst, len) => expand_message_xmd(msg, dst, len, sha256);
const dst = (label, ctx) => concatBytes(utf8ToBytes(label), ctx);
/** HashToScalar(x, DST): hash_to_field with L = 48. */
function hashToScalar(msg, DST) {
	return mod(bytesToNumberBE(xmd(msg, DST, 48)), ORDER);
}
/** HashToGroup(x): P256_XMD:SHA-256_SSWU_RO_ under "HashToGroup-" || ctx. */
function hashToGroup(ctx, msg) {
	return p256_hasher.hashToCurve(msg, { DST: dst("HashToGroup-", ctx) });
}
/** G.ExpandScalars(key, count) (Section 4.2). */
function expandScalars(ctx, key, count) {
	const DST = dst("ExpandScalars-", ctx);
	const scalars = Array.from({ length: count }, (_, i) => hashToScalar(concatBytes(key, i2osp(i, 4)), DST));
	if (scalars.includes(0n)) throw new ACTError("Derive", "derived scalar is zero");
	return scalars;
}
function checkSeed(rand) {
	if (rand.length !== 48) throw new ACTError("Value", `rand must be exactly 48 bytes`);
}
/** G.DeriveScalars(rand, info, count) (Section 4.2). */
function deriveScalars(ctx, rand, info, count) {
	checkSeed(rand);
	return expandScalars(ctx, xmd(concatBytes(rand, u16Prefixed(utf8ToBytes(info))), dst("DeriveScalars-", ctx), NH), count);
}
const padToBlock = (value) => concatBytes(value, new Uint8Array((BLOCK - value.length % BLOCK) % BLOCK));
/** G.DeriveNonces(secret, label, instance, rand, count) (Section 4.3). */
function deriveNonces(ctx, secret, label, instance, rand, count) {
	checkSeed(rand);
	const input = concatBytes(padToBlock(rand), padToBlock(concatBytes(i2osp(secret.length, 4), secret)), u16Prefixed(utf8ToBytes(label)), i2osp(instance.length, 4), instance);
	const key = xmd(input, dst("DeriveNonces-", ctx), NH);
	input.fill(0);
	return expandScalars(ctx, key, count);
}
/** The secret scalar of G.DeriveKeyPair(seed, info) (Section 4.4). */
function deriveKeyScalar(ctx, seed, info) {
	checkSeed(seed);
	const input = concatBytes(seed, u16Prefixed(utf8ToBytes(info)));
	const DST = dst("DeriveKeyPair-", ctx);
	for (let counter = 0; counter < 256; counter++) {
		const skM = hashToScalar(concatBytes(input, i2osp(counter, 1)), DST);
		if (skM !== 0n) return skM;
	}
	throw new ACTError("Derive", "DeriveKeyPair failed");
}
const serializeScalar = (s) => i2osp(s, 32);
const serializeElement = (p) => p.toBytes(true);
/** DeserializeScalar, raising DeserializeError. */
function deserializeScalarOrThrow(bytes) {
	try {
		return deserializeScalar(P256, bytes);
	} catch {
		throw new ACTError("Deserialize", "invalid scalar");
	}
}
/** DeserializeElement, raising DeserializeError (rejects the identity). */
function deserializeElementOrThrow(bytes) {
	try {
		return deserializeElement(P256, bytes);
	} catch {
		throw new ACTError("Deserialize", "invalid element");
	}
}
// src/act.ts
/**
* EC-ACT: Anonymous Credit Tokens, draft-schlesinger-mole-ec-act-00.
*
* Section numbers in comments refer to that draft unless stated otherwise.
*/
/** Ciphersuite identifier of EC-ACT(P-256, SHA-256) (Section 5.1). */
const IDENTIFIER = "P256-SHA256";
/** MAX_BIT_LENGTH for P-256 (Section 5.1). */
const MAX_BIT_LENGTH = 64;
/** Compact NARG ciphersuite of the proofs (Section 4.4). */
const SIGMA_SUITE = "sigma-proofs_Shake128_P256";
/** CreateCredentialProtocolContext (Section 4.1). */
const createProtocolContext = (identifier) => utf8ToBytes(`EC-ACTv1-${identifier}`);
/**
* Instantiates the configuration at balance width L (Section 4.1).
*
* `protocolContext` overrides ctx_proto. Its only use is interoperating with
* implementations of pre-publication drafts, such as act-rs, which uses
* `ACTv1-P256-SHA256`; everything else is unchanged.
*/
function createParams(L, options = {}) {
	if (!Number.isInteger(L) || L < 1 || L > 64) throw new ACTError("Value", `L must be an integer in [1, 64]`);
	const ctxProto = options.protocolContext ?? createProtocolContext("P256-SHA256");
	const gen = (label) => registerFixedBase(hashToGroup(ctxProto, utf8ToBytes(label)));
	return {
		L,
		ctxProto,
		H1: gen("GenH1"),
		H2: gen("GenH2"),
		H3: gen("GenH3"),
		H4: gen("GenH4")
	};
}
/**
* Credentials and Client states are single use (Section 6, "Single use of
* Credentials and states"); this process refuses to use one twice.
*/
const consumed = /* @__PURE__ */ new WeakSet();
const consumedValues = /* @__PURE__ */ new Set();
function valueId(kind, scalars, point) {
	const bytes = concatBytes(utf8ToBytes(kind), ...scalars.map(serializeScalar), serializeElement(point));
	try {
		return bytesToHex(sha256(bytes));
	} finally {
		bytes.fill(0);
	}
}
/**
* Runs `body` with `value` claimed: a concurrent or later use fails, and
* the claim becomes permanent only if `body` succeeds.
*/
async function once(value, what, body, identity) {
	if (consumed.has(value) || identity !== void 0 && consumedValues.has(identity)) throw new ACTError("Value", `${what} was already used`);
	consumed.add(value);
	if (identity !== void 0) consumedValues.add(identity);
	try {
		return await body();
	} catch (e) {
		consumed.delete(value);
		if (identity !== void 0) consumedValues.delete(identity);
		throw e;
	}
}
/** Runs a batch of P-256 multiplications, on WebCrypto where available. */
const mul = (jobs) => mulMany(P256, jobs);
const scalar = (x) => mod(x, ORDER);
const inv = (x) => invertCt(x, ORDER);
function maxAmount(params) {
	return (1n << BigInt(params.L)) - 1n;
}
/** Section 4.3: every amount is checked against 2^L before use. */
function checkAmount(params, x) {
	if (typeof x !== "bigint" || x < 0n || x > maxAmount(params)) throw new ACTError("Amount", "amount outside [0, 2^L)");
}
/** CreateContextScalar (Section 4.2). */
function contextScalar(params, ctxCred) {
	return hashToScalar(concatBytes(u16Prefixed(ctxCred), utf8ToBytes("CredentialContext")), concatBytes(utf8ToBytes("HashToScalar-"), params.ctxProto));
}
/**
* Contexts are coarse (Section 6), so each configuration sees few; caching
* B + ctx * H4 saves a multiplication in every operation.
*/
const contexts = /* @__PURE__ */ new WeakMap();
function context(params, ctxCred) {
	let cache = contexts.get(params);
	if (!cache) {
		cache = /* @__PURE__ */ new Map();
		contexts.set(params, cache);
	}
	const key = bytesToHex(ctxCred);
	let cx = cache.get(key);
	if (!cx) {
		const ctx = contextScalar(params, ctxCred);
		cx = {
			ctx,
			base: Point.BASE.add(params.H4.multiplyUnsafe(ctx))
		};
		if (cache.size >= 64) cache.clear();
		cache.set(key, cx);
	}
	return cx;
}
/** RangeWeights(m) (Section 4.3). */
function rangeWeights(params, m) {
	checkAmount(params, m);
	const n = m.toString(2).length - (m === 0n ? 1 : 0);
	if (n === 0) return [];
	const w = Array.from({ length: n - 1 }, (_, j) => 1n << BigInt(j));
	w.push(m - (1n << BigInt(n - 1)) + 1n);
	return w;
}
/** The weights of a spend with amounts s and a; none for a refresh. */
function spendWeights(params, s, a) {
	checkAmount(params, s);
	checkAmount(params, a);
	if (s + a > maxAmount(params)) throw new ACTError("Amount", "s + a >= 2^L");
	return s + a === 0n ? [] : rangeWeights(params, maxAmount(params) - (s + a));
}
/**
* Bits(x, weights) (Section 4.3), as 0n/1n. Arithmetic only: no branch on x.
* ponytail: JS BigInt is not constant time; this is best effort.
*/
function bits(x, weights) {
	const n = weights.length;
	if (n === 0) return [];
	const top = x >> BigInt(n - 1) & 1n;
	const rest = x - top * (weights[n - 1] ?? 0n);
	return [...Array.from({ length: n - 1 }, (_, j) => rest >> BigInt(j) & 1n), top];
}
/**
* b * P for a secret bit b, as a branch-free select between the identity
* (0 : 1 : 0) and P in projective coordinates.
* ponytail: BigInt arithmetic is best-effort constant time, like noble.
*/
function select(b, P) {
	const nb = 1n - b;
	return new Point(b * P.X, b * P.Y + nb, b * P.Z);
}
const Z = Point.ZERO;
/** sum_j weights[j] * points[j] by Horner over the public weight bits. */
function weightedSum(points, weights) {
	let acc = Point.ZERO;
	const top = Math.max(0, ...weights.map((w) => w.toString(2).length));
	for (let bit = BigInt(top - 1); bit >= 0n; bit--) {
		acc = acc.double();
		points.forEach((p, j) => {
			if ((weights[j] ?? 0n) >> bit & 1n) acc = acc.add(p);
		});
	}
	return acc;
}
/** Tag(label, bindings) (Section 4.4.1). */
function tag(params, label, bindings = []) {
	return concatBytes(params.ctxProto, utf8ToBytes(`-${label}-CMPT-with-${SIGMA_SUITE}`), ...bindings.map(u16Prefixed));
}
/** Prove (Section 4.4.3) with ProverNonces (Section 4.4.2). */
async function prove(params, tagBytes, relation, witness, random, openings) {
	const sessionId = deriveSessionId(tagBytes);
	const instance = relation.serialize();
	const secret = concatBytes(...witness.map(serializeScalar));
	const nonces = deriveNonces(params.ctxProto, secret, "nonce", concatBytes(sessionId, i2osp(instance.length, 4), instance), random(48), witness.length);
	secret.fill(0);
	return await proveCompact(sessionId, relation, witness, nonces, openings);
}
/** Verify (Section 4.4.3). */
async function verify(tagBytes, relation, pok) {
	if (!await verifyCompact(deriveSessionId(tagBytes), relation, pok)) throw new ACTError("Verify", "proof verification failed");
}
/** Relation Commitment(H2, H3, K) (Section 4.5.2). */
function commitmentRelation(params, K) {
	const rel = new LinearRelation(P256);
	rel.addElements(params.H2, params.H3, K);
	rel.addEquation([[3, 1n]], [[
		0,
		1,
		1n
	], [
		1,
		2,
		1n
	]]);
	return rel;
}
/** Relation Signature(A, X_A, X_G) (Section 4.5.3). */
function signatureRelation(A, XA, XG) {
	const rel = new LinearRelation(P256);
	rel.addElements(A, XA, XG);
	rel.addEquation([[2, 1n]], [[
		0,
		1,
		1n
	]]);
	rel.addEquation([[3, 1n]], [[
		0,
		0,
		1n
	]]);
	return rel;
}
const [E, R2, R3, C, R, KSTAR, RN] = [
	0,
	1,
	2,
	3,
	4,
	5,
	6
];
const FIXED_SCALARS = 7;
const [EL_H1, EL_H2, EL_H3, EL_A_PRIME, EL_B_BAR, EL_A_BAR, EL_H1_PRIME, EL_K_N] = [
	1,
	2,
	3,
	4,
	5,
	6,
	7,
	8
];
const FIXED_ELEMENTS = 9;
/**
* Relation Spend (Section 4.6.1), compiled in declaration order. Raises
* VerifyError when the commitments do not match the shape fixed by s and a.
*/
function spendRelation(params, Aprime, Bbar, Abar, H1prime, Kn, s, a, com1, comC) {
	const w = spendWeights(params, s, a);
	const n = w.length;
	if (s + a === 0n !== (comC !== void 0) || com1.length !== n) throw new ACTError("Verify", "spend shape does not match its amounts");
	const rel = new LinearRelation(P256);
	rel.addElements(params.H1, params.H2, params.H3, Aprime, Bbar, Abar, H1prime, Kn);
	rel.addEquation([[EL_A_BAR, 1n]], [[
		E,
		EL_A_PRIME,
		-1n
	], [
		R2,
		EL_B_BAR,
		1n
	]]);
	rel.addEquation([[EL_H1_PRIME, 1n]], [
		[
			R3,
			EL_B_BAR,
			1n
		],
		[
			C,
			EL_H1,
			-1n
		],
		[
			R,
			EL_H3,
			-1n
		]
	]);
	rel.addEquation([[EL_K_N, 1n]], [[
		KSTAR,
		EL_H2,
		1n
	], [
		RN,
		EL_H3,
		1n
	]]);
	if (comC !== void 0) {
		rel.addElements(comC);
		rel.addEquation([[FIXED_ELEMENTS, 1n]], [[
			C,
			EL_H1,
			1n
		], [
			FIXED_SCALARS,
			EL_H3,
			1n
		]]);
		return rel;
	}
	rel.addElements(...com1);
	const [b1, s1, u1] = [
		FIXED_SCALARS,
		FIXED_SCALARS + n,
		FIXED_SCALARS + 2 * n
	];
	for (let j = 0; j < n; j++) {
		const com = FIXED_ELEMENTS + j;
		rel.addEquation([[com, 1n]], [[
			b1 + j,
			EL_H1,
			1n
		], [
			s1 + j,
			EL_H3,
			1n
		]]);
		rel.addEquation([[com, 1n]], [[
			b1 + j,
			com,
			1n
		], [
			u1 + j,
			EL_H3,
			1n
		]]);
	}
	rel.addEquation([
		[EL_K_N, 1n],
		[EL_H1, s],
		...w.map((wj, j) => [FIXED_ELEMENTS + j, wj])
	], [
		[
			C,
			EL_H1,
			1n
		],
		[
			KSTAR,
			EL_H2,
			1n
		],
		[
			RN,
			EL_H3,
			1n
		],
		...w.map((wj, j) => [
			s1 + j,
			EL_H3,
			wj
		])
	]);
	return rel;
}
/** SigningExponent (Section 4.5.1), returning e and x = e + skM. */
function signingExponent(params, skM, label, XA, random) {
	const instance = concatBytes(u16Prefixed(utf8ToBytes(label)), u16Prefixed(serializeElement(XA)));
	const [e = 0n] = deriveNonces(params.ctxProto, serializeScalar(skM), "e", instance, random(48), 1);
	const x = scalar(e + skM);
	if (x === 0n) throw new ACTError("Derive", "e + skM is zero");
	return {
		e,
		x
	};
}
/** Signs X_A as (A, e) and proves it under the tag of `label`. */
async function sign(params, skM, label, XA, random) {
	const { e, x } = signingExponent(params, skM, label, XA, random);
	const [A = Point.ZERO, XG = Point.ZERO] = await mul([[
		XA,
		inv(x),
		true
	], [
		Point.BASE,
		x,
		true
	]]);
	return {
		A,
		e,
		pok: await prove(params, tag(params, label), signatureRelation(A, XA, XG), [x], random)
	};
}
/**
* Checks the Signature proof of (A, e) under pkM on the message
* X_A = B + c * H1 + ctx * H4 + K, computing X_A and X_G in one batch.
*/
async function verifySignature(label, params, pkM, A, e, c, cx, K, pok) {
	const [cH1 = Point.ZERO, eG = Point.ZERO] = await mul([[
		params.H1,
		c,
		false
	], [
		Point.BASE,
		e,
		false
	]]);
	const XA = cx.base.add(cH1).add(K);
	await verify(tag(params, label), signatureRelation(A, XA, eG.add(pkM)), pok);
}
/** B + c * H1 + ctx * H4 + K: X_A of issuance and refunds (c, ctx public). */
async function signedMessage(params, c, cx, K) {
	const [cH1 = Point.ZERO] = await mul([[
		params.H1,
		c,
		false
	]]);
	return cx.base.add(cH1).add(K);
}
/** G.DeriveKeyPair(seed, info). */
async function deriveKeys(params, seed, info) {
	const skM = deriveKeyScalar(params.ctxProto, seed, info);
	const [pkM = Point.ZERO] = await mul([[
		Point.BASE,
		skM,
		true
	]]);
	return {
		skM,
		pkM
	};
}
/** G.GenerateKeyPair(). */
function generateKeys(params, random = randomBytes) {
	return deriveKeys(params, random(48), "GenerateKeyPair");
}
/** IssueRequest (Section 4.5.2). Run by the Client. */
async function issueRequest(params, random = randomBytes) {
	const [k = 0n, r = 0n] = deriveScalars(params.ctxProto, random(48), "IssueRequest", 2);
	const [kH2 = Point.ZERO, rH3 = Point.ZERO] = await mul([[
		params.H2,
		k,
		true
	], [
		params.H3,
		r,
		true
	]]);
	const K = kH2.add(rH3);
	const pok = await prove(params, tag(params, "IssueRequest"), commitmentRelation(params, K), [k, r], random);
	return {
		state: {
			k,
			r,
			K
		},
		request: {
			K,
			pok
		}
	};
}
/** IssueResponse (Section 4.5.3). Run by the Moderator; verifies the request. */
async function issueResponse(params, skM, ctxCred, c, request, random = randomBytes) {
	request = {
		...request,
		pok: request.pok.slice()
	};
	ctxCred = ctxCred.slice();
	checkAmount(params, c);
	await verify(tag(params, "IssueRequest"), commitmentRelation(params, request.K), request.pok);
	const { A, e, pok } = await sign(params, skM, "IssueResponse", await signedMessage(params, c, context(params, ctxCred), request.K), random);
	return {
		A,
		e,
		c,
		pok
	};
}
/**
* FinalizeIssue (Section 4.5.4). Run by the Client; consumes `state` on
* success.
*/
async function finalizeIssue(params, pkM, ctxCred, state, response) {
	const original = state;
	state = { ...state };
	response = {
		...response,
		pok: response.pok.slice()
	};
	return await once(original, "issuance state", async () => {
		checkAmount(params, response.c);
		const cx = context(params, ctxCred);
		const { A, e, c, pok } = response;
		await verifySignature("IssueResponse", params, pkM, A, e, c, cx, state.K, pok);
		return {
			k: state.k,
			c,
			r: state.r,
			A,
			e
		};
	}, valueId("issuance", [state.k, state.r], state.K));
}
/**
* ProveSpend (Section 4.6.2). Run by the Client; consumes `credential`.
*
* The returned state MUST be stored durably before `proof` leaves the Client.
*/
async function proveSpend(params, credential, ctxCred, s, a, ctxSpend, random = randomBytes) {
	const snapshot = { ...credential };
	return once(credential, "credential", () => proveSpendBody(params, snapshot, ctxCred.slice(), s, a, ctxSpend.slice(), random), valueId("credential", [
		snapshot.k,
		snapshot.c,
		snapshot.r,
		snapshot.e
	], snapshot.A));
}
async function proveSpendBody(params, credential, ctxCred, s, a, ctxSpend, random) {
	const { k, c, r, A, e } = credential;
	const { H1, H2, H3 } = params;
	checkAmount(params, s);
	checkAmount(params, a);
	if (s > c || c + a > maxAmount(params)) throw new ACTError("Amount", "balance does not cover");
	const v1 = c - s;
	const refresh = s + a === 0n;
	const w = spendWeights(params, s, a);
	const n = w.length;
	const cx = context(params, ctxCred);
	const derived = deriveScalars(params.ctxProto, random(48), "ProveSpend", 4 + (refresh ? 1 : n));
	const [r1 = 0n, r2 = 0n, kstar = 0n, rn = 0n] = derived;
	const blindings = derived.slice(4);
	const [kH2 = Z, rH3 = Z, cH1 = Z, kstarH2 = Z, rnH3 = Z, ...blindH3] = await mul([
		[
			H2,
			k,
			true
		],
		[
			H3,
			r,
			true
		],
		[
			H1,
			c,
			true
		],
		[
			H2,
			kstar,
			true
		],
		[
			H3,
			rn,
			true
		],
		...blindings.map((sj) => [
			H3,
			sj,
			true
		])
	]);
	const H1prime = cx.base.add(kH2);
	const Bmsg = H1prime.add(cH1).add(rH3);
	const r1r2 = scalar(r1 * r2);
	const [Aprime = Point.ZERO, Bbar = Point.ZERO, X = Point.ZERO, Y = Point.ZERO] = await mul([
		[
			A,
			r1r2,
			true
		],
		[
			Bmsg,
			r1,
			true
		],
		[
			Bmsg,
			r1r2,
			true
		],
		[
			A,
			scalar(e * r1r2),
			true
		]
	]);
	const Abar = X.subtract(Y);
	const r3 = inv(r1);
	const Kn = kstarH2.add(rnH3);
	const witness = [
		e,
		r2,
		r3,
		c,
		r,
		kstar,
		rn
	];
	const openings = /* @__PURE__ */ new Map();
	let com1 = [];
	let comC;
	let rStar;
	if (!refresh) {
		const b1 = bits(v1, w);
		const s1 = blindings;
		com1 = b1.map((b, j) => select(b, H1).add(blindH3[j] ?? Z));
		const u1 = b1.map((b, j) => scalar((1n - b) * (s1[j] ?? 0n)));
		rStar = scalar(s1.reduce((acc, sj, j) => acc + (w[j] ?? 0n) * sj, rn));
		witness.push(...b1, ...s1, ...u1);
		for (const [j, b] of b1.entries()) openings.set(FIXED_ELEMENTS + j, [[EL_H1, b], [EL_H3, s1[j] ?? 0n]]);
	} else {
		const rc = blindings[0] ?? 0n;
		comC = cH1.add(blindH3[0] ?? Z);
		rStar = scalar(rn + rc);
		witness.push(rc);
		openings.set(FIXED_ELEMENTS, [[EL_H1, c], [EL_H3, rc]]);
	}
	const relation = spendRelation(params, Aprime, Bbar, Abar, H1prime, Kn, s, a, com1, comC);
	const pok = await prove(params, tag(params, "Spend", [ctxSpend]), relation, witness, random, openings);
	const Kprime = Kn.add(comC ?? weightedSum(com1, w));
	return {
		state: {
			kstar,
			rStar,
			v1,
			s,
			a,
			Kprime
		},
		proof: {
			k,
			s,
			a,
			Aprime,
			Bbar,
			Kn,
			com1,
			comC,
			pok
		}
	};
}
const token = Symbol("VerifiedSpend");
/**
* Evidence that a spend passed {@link verifySpend} under a given key and
* contexts. Only {@link issueRefund} consumes it, so a raw, unverified spend
* can never be signed.
*
* Before calling issueRefund, the Moderator MUST check it grants the top-up
* `a`, and record `nullifier` atomically, failing if already present
* (Section 4.6.3).
*/
var VerifiedSpend = class {
	#params;
	#skM;
	#cx;
	#Kprime;
	/** Serialized nullifier k, the key of the Moderator's nullifier store. */
	nullifier;
	s;
	a;
	/** @internal */
	constructor(t, params, skM, cx, Kprime, proof) {
		if (t !== token) throw new ACTError("Value", "use verifySpend");
		this.#params = params;
		this.#skM = skM;
		this.#cx = cx;
		this.#Kprime = Kprime;
		this.nullifier = serializeScalar(proof.k);
		this.s = proof.s;
		this.a = proof.a;
	}
	/** @internal */
	static async refund(v, t, random) {
		const params = v.#params;
		checkAmount(params, t);
		if (t > v.s + v.a) throw new ACTError("Amount", "t > s + a");
		const [skM, cx, Kprime] = [
			v.#skM,
			v.#cx,
			v.#Kprime
		];
		return await once(v, "verified spend", async () => {
			const XA = await signedMessage(params, t, cx, Kprime);
			const { A, e, pok } = await sign(params, skM, "Refund", XA, random);
			return {
				A,
				e,
				t,
				pok
			};
		});
	}
};
/** VerifySpend (Section 4.6.3). Run by the Moderator. */
async function verifySpend(params, skM, ctxCred, ctxSpend, proof) {
	proof = {
		...proof,
		com1: [...proof.com1],
		pok: proof.pok.slice()
	};
	ctxSpend = ctxSpend.slice();
	const { k, s, a, Aprime, Bbar, Kn, com1, comC, pok } = proof;
	spendWeights(params, s, a);
	const cx = context(params, ctxCred);
	const [Abar = Point.ZERO, kH2 = Point.ZERO] = await mul([[
		Aprime,
		skM,
		true
	], [
		params.H2,
		k,
		false
	]]);
	const relation = spendRelation(params, Aprime, Bbar, Abar, cx.base.add(kH2), Kn, s, a, com1, comC);
	await verify(tag(params, "Spend", [ctxSpend]), relation, pok);
	return new VerifiedSpend(token, params, skM, cx, balanceCommitment(params, proof), proof);
}
/** BalanceCommitment (Section 4.6.4): K_n + V1. */
function balanceCommitment(params, proof) {
	const V1 = proof.comC ?? weightedSum(proof.com1, spendWeights(params, proof.s, proof.a));
	return proof.Kn.add(V1);
}
/**
* IssueRefund (Section 4.6.4). Run by the Moderator, only on the result of
* a successful {@link verifySpend}, and only once per verified spend.
*/
function issueRefund(verified, t, random = randomBytes) {
	return VerifiedSpend.refund(verified, t, random);
}
/**
* FinalizeRefund (Section 4.6.5). Run by the Client; consumes `state` on
* success. The new Credential has balance c - s + t.
*/
async function finalizeRefund(params, pkM, ctxCred, state, refund) {
	const original = state;
	state = { ...state };
	refund = {
		...refund,
		pok: refund.pok.slice()
	};
	return await once(original, "spend state", async () => {
		const { kstar, rStar, v1, s, a, Kprime } = state;
		const { t } = refund;
		checkAmount(params, t);
		if (t > s + a || v1 + t > maxAmount(params)) throw new ACTError("Amount", "invalid refund amount");
		const cx = context(params, ctxCred);
		await verifySignature("Refund", params, pkM, refund.A, refund.e, t, cx, Kprime, refund.pok);
		return {
			k: kstar,
			c: v1 + t,
			r: rStar,
			A: refund.A,
			e: refund.e
		};
	}, valueId("spend", [
		state.kstar,
		state.rStar,
		state.v1,
		state.s,
		state.a
	], state.Kprime));
}
/** Nw, the witness length of a spend with amounts s and a (Section 4.7). */
function spendWitnessCount(params, s, a) {
	return 7 + (s + a === 0n ? 1 : 3 * spendWeights(params, s, a).length);
}
// src/wire.ts
/**
* Encodings (Section 4.7 of draft-schlesinger-mole-ec-act-00).
*
* Messages use the draft's encodings. Credentials and Client states use the
* draft's storage encoding (and its test-vector representation for states);
* they hold secrets and must be stored accordingly.
*/
const u64 = (x) => i2osp(x, 8);
var Reader = class {
	#off = 0;
	#bytes;
	constructor(bytes) {
		this.#bytes = bytes;
	}
	take(n) {
		if (this.#off + n > this.#bytes.length) throw new ACTError("Deserialize", "truncated");
		const out = this.#bytes.subarray(this.#off, this.#off + n);
		this.#off += n;
		return out;
	}
	scalar() {
		return deserializeScalarOrThrow(this.take(32));
	}
	element() {
		return deserializeElementOrThrow(this.take(33));
	}
	/** A uint64 amount, checked against 2^L (Section 4.3). */
	amount(params) {
		const x = bytesToNumberBE(this.take(8));
		checkAmount(params, x);
		return x;
	}
	/** A compact NARG string of `witnesses` + 1 canonical scalars. */
	pok(witnesses) {
		const pok = this.take((witnesses + 1) * 32);
		for (let i = 0; i < pok.length; i += 32) deserializeScalarOrThrow(pok.subarray(i, i + 32));
		return pok.slice();
	}
	finish() {
		if (this.#off !== this.#bytes.length) throw new ACTError("Deserialize", "trailing bytes");
	}
};
function decode(bytes, read) {
	const r = new Reader(bytes);
	const out = read(r);
	r.finish();
	return out;
}
const encodePublicKey = (pkM) => serializeElement(pkM);
const decodePublicKey = (bytes) => decode(bytes, (r) => r.element());
/** The signing key skM, a secret. */
const encodeSecretKey = (key) => serializeScalar(key.skM);
function decodeSecretKey(bytes) {
	const skM = decode(bytes, (r) => r.scalar());
	if (skM === 0n) throw new ACTError("Deserialize", "zero key");
	return {
		skM,
		pkM: Point.BASE.multiply(skM)
	};
}
const encodeIssueRequest = (m) => concatBytes(serializeElement(m.K), m.pok);
const decodeIssueRequest = (bytes) => decode(bytes, (r) => ({
	K: r.element(),
	pok: r.pok(2)
}));
const encodeIssueResponse = (m) => concatBytes(serializeElement(m.A), serializeScalar(m.e), u64(m.c), m.pok);
const decodeIssueResponse = (params, bytes) => decode(bytes, (r) => ({
	A: r.element(),
	e: r.scalar(),
	c: r.amount(params),
	pok: r.pok(1)
}));
function encodeSpend(m) {
	return concatBytes(serializeScalar(m.k), u64(m.s), u64(m.a), serializeElement(m.Aprime), serializeElement(m.Bbar), serializeElement(m.Kn), ...m.comC ? [serializeElement(m.comC)] : m.com1.map(serializeElement), m.pok);
}
/** Rejects amounts >= 2^L, s + a >= 2^L, and any shape other than s and a fix. */
function decodeSpend(params, bytes) {
	return decode(bytes, (r) => {
		const k = r.scalar();
		const s = r.amount(params);
		const a = r.amount(params);
		const n = spendWeights(params, s, a).length;
		const Aprime = r.element();
		const Bbar = r.element();
		const Kn = r.element();
		const refresh = s + a === 0n;
		const comC = refresh ? r.element() : void 0;
		return {
			k,
			s,
			a,
			Aprime,
			Bbar,
			Kn,
			com1: refresh ? [] : Array.from({ length: n }, () => r.element()),
			comC,
			pok: r.pok(spendWitnessCount(params, s, a))
		};
	});
}
const encodeRefund = (m) => concatBytes(serializeElement(m.A), serializeScalar(m.e), u64(m.t), m.pok);
const decodeRefund = (params, bytes) => decode(bytes, (r) => ({
	A: r.element(),
	e: r.scalar(),
	t: r.amount(params),
	pok: r.pok(1)
}));
const encodeCredential = (c) => concatBytes(serializeScalar(c.k), u64(c.c), serializeScalar(c.r), serializeElement(c.A), serializeScalar(c.e));
const decodeCredential = (params, bytes) => decode(bytes, (r) => ({
	k: r.scalar(),
	c: r.amount(params),
	r: r.scalar(),
	A: r.element(),
	e: r.scalar()
}));
const encodeIssuanceState = (s) => concatBytes(serializeScalar(s.k), serializeScalar(s.r), serializeElement(s.K));
const decodeIssuanceState = (bytes) => decode(bytes, (r) => ({
	k: r.scalar(),
	r: r.scalar(),
	K: r.element()
}));
const encodeSpendState = (s) => concatBytes(serializeScalar(s.kstar), serializeScalar(s.rStar), u64(s.v1), u64(s.s), u64(s.a), serializeElement(s.Kprime));
const decodeSpendState = (params, bytes) => decode(bytes, (r) => ({
	kstar: r.scalar(),
	rStar: r.scalar(),
	v1: r.amount(params),
	s: r.amount(params),
	a: r.amount(params),
	Kprime: r.element()
}));
export { ACTError, IDENTIFIER, MAX_BIT_LENGTH, VerifiedSpend, contextScalar, createParams, createProtocolContext, decodeCredential, decodeIssuanceState, decodeIssueRequest, decodeIssueResponse, decodePublicKey, decodeRefund, decodeSecretKey, decodeSpend, decodeSpendState, deriveKeys, encodeCredential, encodeIssuanceState, encodeIssueRequest, encodeIssueResponse, encodePublicKey, encodeRefund, encodeSecretKey, encodeSpend, encodeSpendState, finalizeIssue, finalizeRefund, generateKeys, issueRefund, issueRequest, issueResponse, proveSpend, rangeWeights, verifySpend };

//# sourceMappingURL=index.mjs.map