import { bls12_381 } from "@noble/curves/bls12-381.js";
import { p256 } from "@noble/curves/nist.js";
import { bytesToNumberBE, bytesToNumberLE, numberToBytesBE } from "@noble/curves/utils.js";
import { normalizeZ } from "@noble/curves/abstract/curve.js";
import { mod } from "@noble/curves/abstract/modular.js";
import { shake128 } from "@noble/hashes/sha3.js";
import { concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
// src/mul.ts
/**
* k * P for k in [0, p). noble's constant-time multiply rejects zero, so
* compute (k + 1) * P - P; only k = p - 1, of negligible probability for a
* secret, takes another path.
*/
function mulCt(P, k, p) {
	return k === p - 1n ? P.negate() : P.multiply(k + 1n).subtract(P);
}
/** Runs one job on noble. */
function mulNoble(suite, [P, k, secret]) {
	return secret ? mulCt(P, k, suite.order) : P.multiplyUnsafe(k);
}
/**
* Runs a batch on noble, merging grouped jobs on the same point: the first
* gets the product of the summed scalar, the others the identity.
*/
function mulManyNoble(suite, jobs) {
	const merged = /* @__PURE__ */ new Map();
	const scalars = jobs.map(([, k]) => k);
	const lead = jobs.map((job, i) => {
		const [P, k, , group] = job;
		if (group === void 0) return i;
		let byPoint = merged.get(group);
		if (!byPoint) {
			byPoint = /* @__PURE__ */ new Map();
			merged.set(group, byPoint);
		}
		const first = byPoint.get(P);
		if (first === void 0) {
			byPoint.set(P, i);
			return i;
		}
		scalars[first] = ((scalars[first] ?? 0n) + k) % suite.order;
		return first;
	});
	return jobs.map(([P, , secret], i) => lead[i] === i ? mulNoble(suite, [
		P,
		scalars[i] ?? 0n,
		secret
	]) : suite.Point.ZERO);
}
/** Runs a batch on the ciphersuite's native backend, or on noble. */
async function mulMany(suite, jobs) {
	if (jobs.length === 0) return [];
	return await suite.mulMany?.(jobs) ?? mulManyNoble(suite, jobs);
}
// src/webcrypto.ts
/**
* P-256 scalar multiplication through WebCrypto ECDH.
*
* ECDH deriveBits(k, Q) returns x(k * Q), computed natively and in constant
* time, off the main thread in most engines. Importing k as a private key
* also yields K = k * G (exported as JWK), and with x0 = x(k * Q) and
* x1 = x(k * (Q + G)) = x(k * Q + K), the affine addition formula
* determines y0 without a square root:
*
*   (yk - y0)^2 = (x1 + x0 + xk) (xk - x0)^2,  y0^2 = x0^3 + a x0 + b
*   => y0 = (yk^2 + x0^3 + a x0 + b - (x1 + x0 + xk)(xk - x0)^2) / (2 yk)
*
* The divisions share one batched inversion, and a job on G costs no
* derivation at all. Each distinct scalar costs one import, each distinct
* point two. Every recovered point is checked to be on the curve; any
* failure falls back to noble for that job.
*
* Secret scalars always take the same path: k * Q is computed as
* (k + 1) * Q - Q, so that k = 0 (a hidden bit, for instance) is not special.
*/
const { Point: P256Point } = p256;
const Fp = P256Point.Fp;
const ORDER = P256Point.Fn.ORDER;
const G = P256Point.BASE;
const { a: A, b: B } = P256Point.CURVE();
/** PKCS#8 PrivateKeyInfo for P-256, ECPrivateKey { version 1, privateKey }. */
const PKCS8_PREFIX = Uint8Array.from([
	48,
	65,
	2,
	1,
	0,
	48,
	19,
	6,
	7,
	42,
	134,
	72,
	206,
	61,
	2,
	1,
	6,
	8,
	42,
	134,
	72,
	206,
	61,
	3,
	1,
	7,
	4,
	39,
	48,
	37,
	2,
	1,
	1,
	4,
	32
]);
const ALG = {
	name: "ECDH",
	namedCurve: "P-256"
};
/** Imported public keys for Q and Q + G, per point. */
const publicKeys = /* @__PURE__ */ new WeakMap();
/** Set once an engine refuses a key format; then noble is used. */
let unsupported = false;
function noble([P, k, secret]) {
	return secret ? mulCt(P, k, ORDER) : P.multiplyUnsafe(k);
}
function b64url(s) {
	const bin = atob((s ?? "").replace(/-/g, "+").replace(/_/g, "/"));
	let x = 0n;
	for (let i = 0; i < bin.length; i++) x = x << 8n | BigInt(bin.charCodeAt(i));
	return x;
}
function rawPublic(x, y) {
	const raw = /* @__PURE__ */ new Uint8Array(65);
	raw[0] = 4;
	raw.set(numberToBytesBE(x, 32), 1);
	raw.set(numberToBytesBE(y, 32), 33);
	return raw;
}
/**
* Runs a batch of P-256 jobs on WebCrypto; shared scalars and points are
* imported once. Resolves to undefined where WebCrypto lacks what it needs.
*/
async function mulManyWebCrypto(jobs) {
	const s = globalThis.crypto?.subtle;
	if (!s || unsupported) return void 0;
	return mulManyWebCrypto0(s, jobs);
}
async function mulManyWebCrypto0(s, jobs) {
	const negated = jobs.map(([, k, secret]) => !secret && k > ORDER >> 1n);
	const scalars = jobs.map(([, k, secret], i) => secret ? k === ORDER - 1n ? void 0 : k + 1n : k === 0n ? void 0 : negated[i] ? ORDER - k : k);
	const privates = /* @__PURE__ */ new Map();
	const privateKey = (k, secret) => {
		let entry = secret ? void 0 : privates.get(k);
		if (!entry) {
			const pkcs8 = new Uint8Array(PKCS8_PREFIX.length + 32);
			pkcs8.set(PKCS8_PREFIX);
			pkcs8.set(numberToBytesBE(k, 32), PKCS8_PREFIX.length);
			entry = s.importKey("pkcs8", pkcs8, ALG, true, ["deriveBits"]).then(async (key) => {
				const jwk = await s.exportKey("jwk", key);
				return {
					key,
					x: b64url(jwk.x),
					y: b64url(jwk.y)
				};
			});
			pkcs8.fill(0);
			if (!secret) privates.set(k, entry);
		}
		return entry;
	};
	const points = [...new Set(jobs.map(([Q]) => Q))].filter((Q) => !publicKeys.has(Q) && !Q.is0() && !Q.equals(G));
	const plus = points.map((Q) => Q.add(G));
	const ok = plus.map((P) => !P.is0());
	const affine = normalizeZ(P256Point, points.flatMap((Q, i) => ok[i] ? [Q, plus[i] ?? Q] : []));
	let at = 0;
	points.forEach((Q, i) => {
		if (!ok[i]) return;
		const a = affine[at++]?.toAffine();
		const b = affine[at++]?.toAffine();
		if (!a || !b) return;
		publicKeys.set(Q, {
			Q: s.importKey("raw", rawPublic(a.x, a.y), ALG, false, []),
			QG: s.importKey("raw", rawPublic(b.x, b.y), ALG, false, [])
		});
	});
	const derive = async (k, Q) => bytesToNumberBE(new Uint8Array(await s.deriveBits({
		name: "ECDH",
		public: await Q
	}, k, 256)));
	const raw = await Promise.all(jobs.map(async ([Q, , secret], i) => {
		const k = scalars[i];
		if (k === void 0) return void 0;
		try {
			const K = await privateKey(k, secret);
			if (Q.equals(G)) return { R: P256Point.fromAffine({
				x: K.x,
				y: K.y
			}) };
			const pub = publicKeys.get(Q);
			if (!pub) return void 0;
			const [x0, x1] = await Promise.all([derive(K.key, pub.Q), derive(K.key, pub.QG)]);
			return {
				x0,
				x1,
				K
			};
		} catch (e) {
			if (e instanceof DOMException && (e.name === "NotSupportedError" || e.name === "DataError")) unsupported = true;
			return;
		}
	}));
	const pending = raw.flatMap((r) => r && "x0" in r ? [r] : []);
	const inverses = Fp.invertBatch(pending.map(({ K }) => Fp.add(K.y, K.y)));
	let next = 0;
	return jobs.map((job, i) => {
		const r = raw[i];
		const [Q, , secret] = job;
		let R;
		if (r && "R" in r) R = r.R;
		else if (r) {
			const inv = inverses[next++] ?? 0n;
			const { x0, x1, K } = r;
			const rhs = Fp.add(Fp.add(Fp.mul(Fp.sqr(x0), x0), Fp.mul(A, x0)), B);
			const d = Fp.sub(K.x, x0);
			const y0 = Fp.mul(Fp.sub(Fp.add(Fp.sqr(K.y), rhs), Fp.mul(Fp.add(Fp.add(x1, x0), K.x), Fp.sqr(d))), inv);
			if (d !== 0n && Fp.sqr(y0) === rhs) R = P256Point.fromAffine({
				x: x0,
				y: y0
			});
		}
		if (!R) return noble(job);
		if (secret) return R.subtract(Q);
		return negated[i] ? R.negate() : R;
	});
}
// src/ciphersuites.ts
var SigmaError = class extends Error {
	name = "SigmaError";
};
function suite(id, Point, Ne, mulMany) {
	return {
		id,
		Point,
		order: Point.Fn.ORDER,
		Ne,
		Ns: 32,
		...mulMany && { mulMany }
	};
}
/**
* Marks a long-lived point, such as a generator of an application, for
* noble's fixed-base table (window 8), built on its first noble
* multiplication; returns it. The synchronous API then multiplies it several
* times faster. The asynchronous API never needs the table.
*/
function registerFixedBase(point) {
	return point.precompute(8);
}
/** sigma-proofs_Shake128_P256 (Section 8.1). */
const P256 = suite("sigma-proofs_Shake128_P256", p256.Point, 33, mulManyWebCrypto);
/** sigma-proofs_Shake128_BLS12381 (Section 8.2). */
const BLS12381 = suite("sigma-proofs_Shake128_BLS12381", bls12_381.G1.Point, 48);
/** Scalar.serialize: I2OSP(s, Ns). */
function serializeScalar(suite, s) {
	return numberToBytesBE(s, suite.Ns);
}
/** Scalar.deserialize: OS2IP, rejecting values outside [0, p). */
function deserializeScalar(suite, bytes) {
	if (bytes.length !== suite.Ns) throw new SigmaError("invalid scalar length");
	const s = bytesToNumberBE(bytes);
	if (s >= suite.order) throw new SigmaError("non-canonical scalar");
	return s;
}
/** Group.serialize of one element; the identity has no encoding. */
function serializeElement(_suite, point) {
	if (point.is0()) throw new SigmaError("cannot serialize the identity");
	return point.toBytes(true);
}
/**
* Group.deserialize of one element: compressed form only, validated
* (on curve, in subgroup), identity rejected.
*/
function deserializeElement(suite, bytes) {
	if (bytes.length !== suite.Ne) throw new SigmaError("invalid element length");
	if (suite.Ne === 33 && bytes[0] !== 2 && bytes[0] !== 3) throw new SigmaError("invalid element encoding");
	let point;
	try {
		point = suite.Point.fromBytes(bytes);
	} catch {
		throw new SigmaError("invalid element encoding");
	}
	if (point.is0()) throw new SigmaError("identity element");
	return point;
}
// src/linear-relation.ts
/**
* Linear relations of draft-irtf-cfrg-sigma-protocols-03, Section 3.
*/
const U32_MAX = 0xffffffff;
function le32(out, value) {
	out.push(value & 255, value >>> 8 & 255, value >>> 16 & 255, value >>> 24 & 255);
}
/**
* A LinearRelation (Section 3.2): elements[0] is the generator, and every
* further element is registered with {@link addElements}.
*/
var LinearRelation = class LinearRelation {
	suite;
	elements;
	equations = [];
	constructor(suite) {
		this.suite = suite;
		this.elements = [suite.Point.BASE];
	}
	/** Registers group elements; returns the index of the first one. */
	addElements(...points) {
		const first = this.elements.length;
		this.elements.push(...points);
		return first;
	}
	/** Appends `sum(image) = sum(terms)`. Coefficients are reduced mod p. */
	addEquation(image, terms) {
		const p = this.suite.order;
		this.equations.push({
			image: image.map(([e, c]) => [e, mod(c, p)]),
			terms: terms.map(([s, e, c]) => [
				s,
				e,
				mod(c, p)
			])
		});
	}
	/** num_scalars(instance): one past the largest scalar index. */
	get numScalars() {
		let n = 0;
		for (const eq of this.equations) for (const [s] of eq.terms) n = Math.max(n, s + 1);
		return n;
	}
	/** SerializeLinearRelation (Section 3.6), reflecting the current mutable instance. */
	serialize() {
		const { suite } = this;
		const head = [];
		const parts = [];
		const flush = () => {
			parts.push(Uint8Array.from(head));
			head.length = 0;
		};
		le32(head, this.equations.length);
		for (const { image, terms } of this.equations) {
			le32(head, image.length);
			for (const [e, c] of image) {
				le32(head, e);
				flush();
				parts.push(serializeScalar(suite, c));
			}
			le32(head, terms.length);
			for (const [s, e, c] of terms) {
				le32(head, s);
				le32(head, e);
				flush();
				parts.push(serializeScalar(suite, c));
			}
		}
		flush();
		const rest = this.elements.slice(1);
		if (rest.some((p) => p.is0())) throw new SigmaError("identity element in relation");
		for (const p of normalizeZ(suite.Point, rest)) parts.push(p.toBytes(true));
		let len = 0;
		for (const p of parts) len += p.length;
		const out = new Uint8Array(len);
		let off = 0;
		for (const p of parts) {
			out.set(p, off);
			off += p.length;
		}
		return out;
	}
	/** Parses SerializeLinearRelation output. Does not validate the instance. */
	static deserialize(suite, bytes) {
		let off = 0;
		const take = (n) => {
			if (off + n > bytes.length) throw new SigmaError("truncated relation");
			const out = bytes.subarray(off, off + n);
			off += n;
			return out;
		};
		const u32 = () => {
			const b = take(4);
			return ((b[0] ?? 0) | (b[1] ?? 0) << 8 | (b[2] ?? 0) << 16 | (b[3] ?? 0) << 24) >>> 0;
		};
		const scalar = () => deserializeScalar(suite, take(suite.Ns));
		const rel = new LinearRelation(suite);
		const numEquations = u32();
		for (let i = 0; i < numEquations; i++) {
			const image = [];
			for (let n = u32(); n > 0; n--) image.push([u32(), scalar()]);
			const terms = [];
			for (let n = u32(); n > 0; n--) terms.push([
				u32(),
				u32(),
				scalar()
			]);
			rel.equations.push({
				image,
				terms
			});
		}
		if ((bytes.length - off) % suite.Ne !== 0) throw new SigmaError("trailing bytes in relation");
		while (off < bytes.length) rel.elements.push(deserializeElement(suite, take(suite.Ne)));
		return rel;
	}
	/**
	* ValidateInstance (Section 3.5). Throws on an invalid instance and
	* returns image(instance), which both prover and verifier need.
	*/
	validate() {
		const { elements, equations, suite } = this;
		const fail = (why) => {
			throw new SigmaError(`invalid instance: ${why}`);
		};
		if (equations.length === 0) fail("no equations");
		if (equations.length > U32_MAX || elements.length > 4294967296) fail("too large");
		if (!elements[0]?.equals(suite.Point.BASE)) fail("elements[0] is not the generator");
		if (elements.some((e) => e.is0())) fail("identity element");
		let numTerms = 0;
		for (const { terms } of equations) {
			numTerms += terms.length;
			for (const [s] of terms) if (!Number.isInteger(s) || s < 0 || s > U32_MAX) fail("index out of range");
		}
		const numScalars = this.numScalars;
		if (numScalars > numTerms) fail("unused scalar");
		const elementUsed = new Uint8Array(elements.length);
		const scalarUsed = new Uint8Array(numScalars);
		const index = (i, bound) => Number.isInteger(i) && i >= 0 && i < bound ? i : fail("index out of range");
		for (const { image, terms } of equations) {
			if (image.length === 0 || terms.length === 0) fail("empty equation side");
			for (const [e] of image) elementUsed[index(e, elements.length)] = 1;
			for (const [s, e] of terms) {
				scalarUsed[index(s, numScalars)] = 1;
				elementUsed[index(e, elements.length)] = 1;
			}
		}
		if (elementUsed.subarray(1).includes(0)) fail("unused element");
		if (scalarUsed.includes(0)) fail("unused scalar");
		const image = equations.map((eq) => lincombPublic(this, eq.image));
		if (image.some((p) => p.is0())) fail("identity image");
		const columnDone = new Uint8Array(numScalars);
		let remaining = numScalars;
		for (const { terms } of equations) {
			if (remaining === 0) break;
			const column = /* @__PURE__ */ new Map();
			for (const [s, e, c] of terms) {
				if (columnDone[s]) continue;
				const term = scale(elements[e] ?? fail("index"), c, suite.order);
				column.set(s, column.get(s)?.add(term) ?? term);
			}
			for (const [s, p] of column) if (!p.is0()) {
				columnDone[s] = 1;
				remaining--;
			}
		}
		if (remaining > 0) fail("identity column");
		return image;
	}
	/**
	* The prover commitment map(instance, nonces) (Section 4.2.1). Terms on
	* the same element are merged, so each distinct element costs one
	* constant-time multiplication, all batched.
	*
	* `openings` optionally gives, for an element index, a representation
	* sum(coeff * elements[e]) known to the prover. Terms on that element are
	* then committed through the representation, which lets the prover use
	* fixed-base multiplications instead of a variable-base one. A wrong
	* opening only produces a proof that fails to verify.
	*/
	async commit(nonces, openings) {
		const p = this.suite.order;
		const sums = this.equations.map(({ terms }) => {
			const byElement = /* @__PURE__ */ new Map();
			const add = (e, k) => {
				byElement.set(e, mod((byElement.get(e) ?? 0n) + k, p));
			};
			for (const [s, e, c] of terms) {
				const k = c * (nonces[s] ?? 0n);
				const opening = openings?.get(e);
				if (opening) for (const [e2, c2] of opening) add(e2, k * c2);
				else add(e, k);
			}
			return byElement;
		});
		return this.evaluate(sums, true);
	}
	/**
	* SimulateCommitment (Section 4.4): map(instance, response) -
	* challenge * image. Only public values are involved.
	*/
	async simulate(challenge, response, image) {
		const p = this.suite.order;
		const minusC = mod(-challenge, p);
		const extra = [];
		const sums = this.equations.map(({ terms, image: imageTerms }, i) => {
			const byElement = /* @__PURE__ */ new Map();
			for (const [s, e, c] of terms) byElement.set(e, mod((byElement.get(e) ?? 0n) + c * (response[s] ?? 0n), p));
			const single = imageTerms.length === 1 ? imageTerms[0] : void 0;
			const entry = single ? [this.elements[single[0]], mod(single[1] * minusC, p)] : [image[i], minusC];
			extra.push(entry);
			return byElement;
		});
		return this.evaluate(sums, false, extra);
	}
	/**
	* sum_e k_e * elements[e] for every equation, all terms in one batch; the
	* driver picks the backend for each. `extra[i] = [P, k]` adds k * P.
	*/
	async evaluate(sums, secret, extra = []) {
		const { suite } = this;
		const jobs = [];
		const slots = [];
		const acc = sums.map((byElement, i) => {
			const mine = [];
			const sum = suite.Point.ZERO;
			for (const [e, k] of byElement) {
				const base = this.elements[e];
				if (!base || !secret && k === 0n) continue;
				mine.push(jobs.push([
					base,
					k,
					secret,
					i
				]) - 1);
			}
			const [img, k] = extra[i] ?? [void 0, 0n];
			if (img && (secret || k !== 0n)) mine.push(jobs.push([
				img,
				k,
				secret,
				i
			]) - 1);
			slots.push(mine);
			return sum;
		});
		const results = await mulMany(suite, jobs);
		return acc.map((sum, i) => (slots[i] ?? []).reduce((s, j) => s.add(results[j] ?? suite.Point.ZERO), sum));
	}
};
function scale(point, coeff, p) {
	if (coeff === 1n) return point;
	return coeff === p - 1n ? point.negate() : point.multiplyUnsafe(coeff);
}
function lincombPublic(rel, terms) {
	let acc = rel.suite.Point.ZERO;
	for (const [e, c] of terms) {
		const base = rel.elements[e];
		if (base) acc = acc.add(scale(base, c, rel.suite.order));
	}
	return acc;
}
// src/fiat-shamir.ts
/**
* Non-interactive Sigma protocols: draft-irtf-cfrg-sigma-protocols-03,
* Section 5, under the SHAKE128 duplex sponge of
* draft-irtf-cfrg-fiat-shamir-03.
*/
/** Sections 3.6 and 5.2: bind arithmetic and transcript to one instance across awaits. */
function snapshotRelation(relation) {
	const copy = new LinearRelation({ ...relation.suite });
	copy.elements.splice(0, copy.elements.length, ...relation.elements);
	for (const { image, terms } of relation.equations) copy.equations.push({
		image: image.map(([e, c]) => [e, c]),
		terms: terms.map(([s, e, c]) => [
			s,
			e,
			c
		])
	});
	return copy;
}
const SESSION_ID_LABEL = utf8ToBytes("irtf-cfrg-fiat-shamir/session-id");
/**
* DS.Init(session_id) (fiat-shamir Section 3.2.1). With the XOF duplex
* sponge, absorbing then squeezing is the XOF of the concatenation.
*/
function spongeInit(sessionId) {
	if (sessionId.length !== 32) throw new SigmaError("session id must be 32 bytes");
	const xof = shake128.create();
	xof.update(sessionId);
	xof.update(/* @__PURE__ */ new Uint8Array(136));
	return xof;
}
/** DeriveSessionID(tag) (fiat-shamir Section 5.1). */
function deriveSessionId(tag) {
	const xof = spongeInit(SESSION_ID_LABEL);
	xof.update(typeof tag === "string" ? utf8ToBytes(tag) : tag);
	return xof.xof(32);
}
/** DecodeField(buf, p, 1): little-endian, reduced mod p (fiat-shamir Section 4.2.3). */
function decodeField(suite, buf) {
	return mod(bytesToNumberLE(buf), suite.order);
}
/** DeriveChallenge (Section 5.2), from a session id rather than a tag. */
function deriveChallenge(relation, sessionId, commitments) {
	const { suite } = relation;
	const xof = spongeInit(sessionId);
	xof.update(relation.serialize());
	if (commitments.some((c) => c.is0())) throw new SigmaError("identity commitment");
	for (const c of normalizeZ(suite.Point, [...commitments])) xof.update(c.toBytes(true));
	return decodeField(suite, xof.xof(suite.Ns + 16));
}
/** Uniform nonces from the system CSPRNG. */
function randomNonces(suite, count) {
	return Array.from({ length: count }, () => mod(bytesToNumberBE(randomBytes(suite.Ns + 16)), suite.order));
}
function checkProverInputs(relation, witness, nonces) {
	const image = relation.validate();
	const n = relation.numScalars;
	if (witness.length !== n || nonces.length !== n) throw new SigmaError("wrong witness length");
	return image;
}
function responses(relation, witness, nonces, challenge) {
	const { suite } = relation;
	return nonces.map((k, i) => serializeScalar(suite, mod(k + (witness[i] ?? 0n) * challenge, suite.order)));
}
/**
* ProveCompact (Section 5.5): challenge || response.
*
* `nonces` are the prover's commitment randomness, one per witness scalar;
* they default to fresh CSPRNG output and MUST never be reused. `openings` is
* an optional prover speed-up; see {@link LinearRelation.commit}.
*/
async function proveCompact(sessionId, relation, witness, nonces = randomNonces(relation.suite, witness.length), openings) {
	relation = snapshotRelation(relation);
	sessionId = sessionId.slice();
	witness = [...witness];
	nonces = [...nonces];
	checkProverInputs(relation, witness, nonces);
	const commitments = await relation.commit(nonces, openings);
	const challenge = deriveChallenge(relation, sessionId, commitments);
	return concatBytes(serializeScalar(relation.suite, challenge), ...responses(relation, witness, nonces, challenge));
}
/** VerifyCompact (Section 5.5). */
async function verifyCompact(sessionId, relation, proof) {
	try {
		relation = snapshotRelation(relation);
		sessionId = sessionId.slice();
		const { suite } = relation;
		const image = relation.validate();
		const n = relation.numScalars;
		if (proof.length !== suite.Ns * (n + 1)) return false;
		const [challenge = 0n, ...response] = Array.from({ length: n + 1 }, (_, i) => deserializeScalar(suite, proof.subarray(i * suite.Ns, (i + 1) * suite.Ns)));
		const commitments = await relation.simulate(challenge, response, image);
		return deriveChallenge(relation, sessionId, commitments) === challenge;
	} catch (e) {
		if (e instanceof SigmaError) return false;
		throw e;
	}
}
/** ProveBatchable (Section 5.4): commitment || response. */
async function proveBatchable(sessionId, relation, witness, nonces = randomNonces(relation.suite, witness.length), openings) {
	relation = snapshotRelation(relation);
	sessionId = sessionId.slice();
	witness = [...witness];
	nonces = [...nonces];
	checkProverInputs(relation, witness, nonces);
	const commitments = await relation.commit(nonces, openings);
	const challenge = deriveChallenge(relation, sessionId, commitments);
	return concatBytes(...normalizeZ(relation.suite.Point, commitments).map((c) => c.toBytes(true)), ...responses(relation, witness, nonces, challenge));
}
/** VerifyBatchable (Section 5.4). */
async function verifyBatchable(sessionId, relation, proof) {
	try {
		relation = snapshotRelation(relation);
		sessionId = sessionId.slice();
		const { suite } = relation;
		const image = relation.validate();
		const m = relation.equations.length;
		const n = relation.numScalars;
		if (proof.length !== suite.Ne * m + suite.Ns * n) return false;
		const commitments = Array.from({ length: m }, (_, i) => deserializeElement(suite, proof.subarray(i * suite.Ne, (i + 1) * suite.Ne)));
		const base = suite.Ne * m;
		const response = Array.from({ length: n }, (_, i) => deserializeScalar(suite, proof.subarray(base + i * suite.Ns, base + (i + 1) * suite.Ns)));
		const challenge = deriveChallenge(relation, sessionId, commitments);
		return (await relation.simulate(challenge, response, image)).every((p, i) => {
			const c = commitments[i];
			return c !== void 0 && p.equals(c);
		});
	} catch (e) {
		if (e instanceof SigmaError) return false;
		throw e;
	}
}
export { BLS12381, LinearRelation, P256, SigmaError, decodeField, deriveSessionId, deserializeElement, deserializeScalar, mulMany, proveBatchable, proveCompact, randomNonces, registerFixedBase, serializeElement, serializeScalar, spongeInit, verifyBatchable, verifyCompact };

//# sourceMappingURL=index.mjs.map