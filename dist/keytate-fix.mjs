#!/usr/bin/env node
import { createRequire as __kfCreateRequire } from 'node:module'; const require = __kfCreateRequire(import.meta.url);
var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res) => function __init() {
  return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
};
var __export = (target, all2) => {
  for (var name in all2)
    __defProp(target, name, { get: all2[name], enumerable: true });
};

// src/engine/rules/util.ts
function* all(re, text) {
  const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
  let m;
  while (m = g.exec(text)) {
    yield m;
    if (m[0].length === 0) g.lastIndex++;
  }
}
function versionLt(a, b) {
  const pa = a.replace(/^[^\d]*/, "").split(/[.+-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.split(".").map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x !== y) return x < y;
  }
  return false;
}
var codemod, issue, none, PASSWORD_MIGRATION;
var init_util = __esm({
  "src/engine/rules/util.ts"() {
    "use strict";
    codemod = (id) => ({ kind: "codemod", codemod: id });
    issue = (reason) => ({ kind: "issue", reason });
    none = { kind: "none" };
    PASSWORD_MIGRATION = "Passwords cannot be re-hashed in bulk because the plaintexts are unknown, and the rehash has to happen in your login handler where the stored hash is written. Migrate on login: verify the password against the stored legacy hash; if it matches, hash it again with Argon2id (or bcrypt), store that with a version marker, and use it from then on. New accounts get the new hash directly. After a set period, force a password reset for accounts that never logged in, then delete the legacy check.";
  }
});

// src/engine/rules/deps.ts
import { posix } from "node:path";
function parseLockfile(f) {
  const name = posix.basename(f.path);
  const out = [];
  const add = (ecosystem, n, v) => n && v && out.push({ ecosystem, name: ecosystem === "pypi" ? n.toLowerCase().replace(/_/g, "-") : n, version: v, lockfile: f.path });
  try {
    if (name === "package-lock.json" || name === "npm-shrinkwrap.json") {
      const j = JSON.parse(f.content);
      if (j.packages) {
        for (const [k, v] of Object.entries(j.packages)) {
          const i = k.lastIndexOf("node_modules/");
          if (i >= 0 && v.version) add("npm", k.slice(i + 13), v.version);
        }
      } else if (j.dependencies) {
        const walk2 = (deps) => {
          for (const [n, v] of Object.entries(deps)) {
            if (v.version) add("npm", n, v.version);
            if (v.dependencies) walk2(v.dependencies);
          }
        };
        walk2(j.dependencies);
      }
    } else if (name === "yarn.lock") {
      for (const m of all(/^"?((?:@[^@\s"/]+\/)?[^@\s",]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?\s+"?([^"\s]+)"?/m, f.content)) add("npm", m[1], m[2]);
    } else if (name === "pnpm-lock.yaml") {
      for (const m of all(/^\s{2}['"]?\/?((?:@[^@/\s]+\/)?[^@\s'"/]+)@(\d[^:('"\s]*)/m, f.content)) add("npm", m[1], m[2]);
    } else if (/^requirements[\w.-]*\.txt$/i.test(name)) {
      for (const m of all(/^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([\w.]+)/m, f.content)) add("pypi", m[1], m[2]);
    } else if (name === "poetry.lock") {
      for (const m of all(/\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/, f.content)) add("pypi", m[1], m[2]);
    } else if (name === "Pipfile.lock") {
      const j = JSON.parse(f.content);
      for (const section of ["default", "develop"]) for (const [n, v] of Object.entries(j[section] ?? {})) if (v.version) add("pypi", n, v.version.replace(/^==/, ""));
    } else if (name === "go.mod") {
      for (const m of all(/^\s*(?:require\s+)?([\w.-]+\.[\w.-]+\/[^\s]+)\s+v(\d[^\s]*)/m, f.content)) add("golang", m[1], m[2]);
    }
  } catch {
  }
  return out;
}
function depRules({ file, facts }) {
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const d of facts.dependencies) {
    if (d.lockfile !== file.path) continue;
    for (const a of ADVISORIES) {
      if (a.ecosystem !== d.ecosystem || a.name !== d.name) continue;
      if (a.below && !versionLt(d.version, a.below)) continue;
      const key = `${d.name}@${d.version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const idx = file.content.indexOf(d.ecosystem === "npm" && file.path.endsWith(".json") ? `node_modules/${d.name}"` : d.name);
      out.push({
        ruleId: `dep.${d.ecosystem}.${d.name}`,
        category: "dependency",
        tier: a.tier,
        severity: a.severity,
        title: `${a.title} (${d.version} installed)`,
        detail: a.detail,
        offset: Math.max(0, idx),
        match: key,
        fix: a.below ? issue(`Upgrade ${d.name} to ${a.below} or later; dependency upgrades are left to your update tooling so lockfiles stay consistent.`) : a.tier === "quantum" ? none : issue(`Replace ${d.name}.`),
        data: { name: d.name, version: d.version, ecosystem: d.ecosystem }
      });
    }
  }
  return out;
}
var ADVISORIES;
var init_deps = __esm({
  "src/engine/rules/deps.ts"() {
    "use strict";
    init_util();
    ADVISORIES = [
      { ecosystem: "npm", name: "jsonwebtoken", below: "9.0.0", tier: "exposed", severity: "high", title: "jsonwebtoken below 9.0.0", detail: "Versions before 9.0.0 accept insecure key types and algorithm combinations (CVE-2022-23539, CVE-2022-23540, CVE-2022-23541). Upgrade to 9.x." },
      { ecosystem: "npm", name: "express-jwt", below: "6.0.0", tier: "exposed", severity: "high", title: "express-jwt below 6.0.0", detail: "Versions before 6.0.0 do not require an algorithms list (CVE-2020-15084)." },
      { ecosystem: "npm", name: "crypto-js", below: "4.2.0", tier: "exposed", severity: "high", title: "crypto-js below 4.2.0", detail: "PBKDF2 defaults to SHA-1 with one iteration (CVE-2023-46233). crypto-js is also discontinued; prefer node:crypto or Web Crypto." },
      { ecosystem: "npm", name: "node-forge", below: "1.3.0", tier: "broken", severity: "high", title: "node-forge below 1.3.0", detail: "RSA PKCS#1 v1.5 signature verification can be forged (CVE-2022-24771, CVE-2022-24772)." },
      { ecosystem: "npm", name: "elliptic", below: "6.6.1", tier: "broken", severity: "high", title: "elliptic below 6.6.1", detail: "Several ECDSA and EdDSA signature verification flaws (CVE-2024-42459, CVE-2024-42460, CVE-2024-42461, CVE-2024-48948)." },
      { ecosystem: "npm", name: "jsrsasign", below: "11.0.0", tier: "exposed", severity: "high", title: "jsrsasign below 11.0.0", detail: "RSA PKCS#1 v1.5 decryption is open to the Marvin timing attack (CVE-2024-21484). RSA-only: no post-quantum path." },
      { ecosystem: "npm", name: "jose", below: "4.15.5", tier: "exposed", severity: "medium", title: "jose below 4.15.5", detail: "JWE decompression can be abused for denial of service (CVE-2024-28176)." },
      { ecosystem: "npm", name: "bcrypt", below: "5.0.0", tier: "exposed", severity: "medium", title: "bcrypt below 5.0.0", detail: "Passwords with embedded NUL bytes are truncated (CVE-2020-7689)." },
      { ecosystem: "npm", name: "node-rsa", below: null, tier: "quantum", severity: "low", title: "node-rsa (RSA only)", detail: "RSA-only library defaulting to PKCS#1 v1.5, with no post-quantum path. Plan a move to node:crypto." },
      { ecosystem: "npm", name: "md5", below: null, tier: "exposed", severity: "low", title: "md5 package", detail: "A standalone MD5 implementation. Fine for checksums; never for security." },
      { ecosystem: "pypi", name: "pycrypto", below: null, tier: "broken", severity: "high", title: "pycrypto (unmaintained)", detail: "Unmaintained since 2013 with a known heap overflow (CVE-2013-7459). Replace with pycryptodome or cryptography." },
      { ecosystem: "pypi", name: "pyjwt", below: "2.4.0", tier: "exposed", severity: "high", title: "PyJWT below 2.4.0", detail: "Algorithm confusion with some key types (CVE-2022-29217). Upgrade to 2.4.0 or later." },
      { ecosystem: "pypi", name: "python-jose", below: "3.4.0", tier: "exposed", severity: "high", title: "python-jose below 3.4.0", detail: "Algorithm confusion and JWE decompression issues (CVE-2024-33663, CVE-2024-33664)." },
      { ecosystem: "pypi", name: "rsa", below: "4.7", tier: "exposed", severity: "medium", title: "rsa below 4.7", detail: "Bleichenbacher-style timing attack on decryption (CVE-2020-25658). RSA-only: no post-quantum path." },
      { ecosystem: "pypi", name: "ecdsa", below: null, tier: "exposed", severity: "medium", title: "python-ecdsa", detail: "Vulnerable to the Minerva timing attack and the maintainers will not fix it (CVE-2024-23342). Use cryptography." },
      { ecosystem: "pypi", name: "cryptography", below: "42.0.4", tier: "exposed", severity: "medium", title: "cryptography below 42.0.4", detail: "NULL dereference in PKCS#12 handling (CVE-2024-26130). Upgrade; newer releases also add ML-KEM support." },
      { ecosystem: "golang", name: "github.com/dgrijalva/jwt-go", below: null, tier: "broken", severity: "high", title: "dgrijalva/jwt-go (archived)", detail: "Archived with an unfixed audience-check bypass (CVE-2020-26160). Move to github.com/golang-jwt/jwt/v5." },
      { ecosystem: "golang", name: "github.com/golang-jwt/jwt/v4", below: "4.5.2", tier: "exposed", severity: "medium", title: "golang-jwt v4 below 4.5.2", detail: "Excessive memory allocation while parsing headers (CVE-2025-30204)." },
      { ecosystem: "golang", name: "github.com/golang-jwt/jwt/v5", below: "5.2.2", tier: "exposed", severity: "medium", title: "golang-jwt v5 below 5.2.2", detail: "Excessive memory allocation while parsing headers (CVE-2025-30204)." },
      { ecosystem: "golang", name: "golang.org/x/crypto", below: "0.35.0", tier: "exposed", severity: "medium", title: "golang.org/x/crypto below 0.35.0", detail: "SSH authorization bypass and denial of service fixes (CVE-2024-45337, CVE-2025-22869)." }
    ];
  }
});

// src/engine/types.ts
var TIERS, TIER_LABEL, SEVERITIES;
var init_types = __esm({
  "src/engine/types.ts"() {
    "use strict";
    TIERS = ["broken", "exposed", "quantum"];
    TIER_LABEL = {
      broken: "Broken now",
      exposed: "AI and implementation exposed",
      quantum: "Quantum exposed"
    };
    SEVERITIES = ["critical", "high", "medium", "low", "info"];
  }
});

// src/engine/cbom.ts
import { randomUUID } from "node:crypto";
function purl(d) {
  const name = d.ecosystem === "npm" && d.name.startsWith("@") ? `%40${d.name.slice(1)}` : d.name;
  return `pkg:${PURL_TYPE[d.ecosystem]}/${name}@${d.ecosystem === "golang" ? "v" : ""}${d.version}`;
}
function cryptoProperties(a) {
  if (a.assetType === "protocol") {
    return { assetType: "protocol", protocolProperties: { type: a.protocol?.type ?? "tls", ...a.protocol?.version ? { version: a.protocol.version } : {} } };
  }
  if (a.assetType === "related-crypto-material") {
    return { assetType: "related-crypto-material", relatedCryptoMaterialProperties: { type: "private-key" } };
  }
  return {
    assetType: "algorithm",
    algorithmProperties: {
      primitive: a.primitive ?? "unknown",
      ...a.parameterSet ? { parameterSetIdentifier: a.parameterSet } : {},
      ...a.mode ? { mode: a.mode } : {},
      ...a.functions ? { cryptoFunctions: a.functions } : {},
      ...a.classicalLevel != null ? { classicalSecurityLevel: a.classicalLevel } : {},
      ...a.nistQuantumLevel != null ? { nistQuantumSecurityLevel: a.nistQuantumLevel } : {}
    }
  };
}
function buildCbom(opts) {
  const byAsset = /* @__PURE__ */ new Map();
  for (const f of opts.findings) {
    if (!f.asset) continue;
    const key = f.asset.name;
    const entry = byAsset.get(key) ?? { asset: f.asset, findings: [] };
    entry.findings.push(f);
    byAsset.set(key, entry);
  }
  const cryptoComponents = [...byAsset.values()].map(({ asset, findings }) => {
    const worst2 = TIERS.find((t) => findings.some((f) => f.tier === t)) ?? "quantum";
    const maxScore = Math.max(...findings.map((f) => f.score));
    const contexts = [...new Set(findings.flatMap((f) => f.contexts))];
    return {
      type: "cryptographic-asset",
      "bom-ref": `crypto/${asset.assetType}/${slug(asset.name)}`,
      name: asset.name,
      cryptoProperties: cryptoProperties(asset),
      evidence: {
        occurrences: findings.map((f) => ({ location: f.file, line: f.line, additionalContext: f.ruleId }))
      },
      properties: [
        { name: "keytate:tier", value: worst2 },
        { name: "keytate:max-risk-score", value: String(maxScore) },
        ...contexts.length ? [{ name: "keytate:protects", value: contexts.join(",") }] : []
      ]
    };
  });
  const libs = /* @__PURE__ */ new Map();
  for (const d of opts.dependencies) if (CRYPTO_LIBS.has(d.name)) libs.set(purl(d), d);
  const libraryComponents = [...libs.entries()].map(([p, d]) => ({
    type: "library",
    "bom-ref": p,
    name: d.name,
    version: d.version,
    purl: p,
    evidence: { occurrences: [{ location: d.lockfile }] }
  }));
  const rootRef = `repo/${slug(opts.repo)}`;
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: (opts.timestamp ?? /* @__PURE__ */ new Date()).toISOString(),
      tools: { components: [{ type: "application", name: TOOL.name, version: TOOL.version }] },
      component: { type: "application", "bom-ref": rootRef, name: opts.repo, version: opts.commit.slice(0, 12) }
    },
    components: [...cryptoComponents, ...libraryComponents],
    dependencies: [{ ref: rootRef, dependsOn: [...cryptoComponents.map((c) => c["bom-ref"]), ...libraryComponents.map((c) => c["bom-ref"])] }]
  };
}
var TOOL, CRYPTO_LIBS, slug, PURL_TYPE;
var init_cbom = __esm({
  "src/engine/cbom.ts"() {
    "use strict";
    init_deps();
    init_types();
    TOOL = { name: "keytate-fix", version: "0.1.0" };
    CRYPTO_LIBS = /* @__PURE__ */ new Set([
      ...ADVISORIES.map((a) => a.name),
      "bcrypt",
      "bcryptjs",
      "argon2",
      "scrypt-js",
      "tweetnacl",
      "libsodium-wrappers",
      "@noble/hashes",
      "@noble/curves",
      "@noble/post-quantum",
      "node-jose",
      "jwk-to-pem",
      "jwks-rsa",
      "openpgp",
      "sshpk",
      "selfsigned",
      "@peculiar/webcrypto",
      "pycryptodome",
      "pycryptodomex",
      "pynacl",
      "passlib",
      "argon2-cffi",
      "bcrypt",
      "pyopenssl",
      "paramiko",
      "authlib",
      "itsdangerous",
      "oqs",
      "liboqs-python",
      "golang.org/x/crypto",
      "github.com/cloudflare/circl",
      "github.com/open-quantum-safe/liboqs-go",
      "filippo.io/age",
      "github.com/lestrrat-go/jwx",
      "github.com/lestrrat-go/jwx/v2",
      "github.com/go-jose/go-jose/v4",
      "gopkg.in/square/go-jose.v2"
    ]);
    slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    PURL_TYPE = { npm: "npm", pypi: "pypi", golang: "golang" };
  }
});

// src/engine/context.ts
function dataContexts(path, around) {
  const out = [];
  for (const [ctx, re] of Object.entries(CONTEXT_PATTERNS)) {
    if (re.test(path) || re.test(around)) out.push(ctx);
  }
  return out;
}
function hashUse(around) {
  if (/usedforsecurity\s*=\s*False/.test(around)) return "non-security";
  if (EXTERNAL.test(around)) return "integrity-external";
  if (PASSWORD.test(around)) return "password";
  if (SECURITY.test(around)) return "security";
  if (NON_SECURITY.test(around)) return "non-security";
  return "unknown";
}
function isTokenContext(around) {
  return TOKEN_WORDS.test(around);
}
function looksLikeBrowser(path, code2) {
  if (/^\s*['"]use client['"]/m.test(code2)) return true;
  if (/(^|\/)(public|static|www|client|frontend|browser|components)\//i.test(path)) return true;
  if (/\bwindow\.|\bdocument\.|\blocalStorage\b/.test(code2)) return true;
  return false;
}
var CONTEXT_PATTERNS, PASSWORD, SECURITY, NON_SECURITY, EXTERNAL, TOKEN_WORDS;
var init_context = __esm({
  "src/engine/context.ts"() {
    "use strict";
    CONTEXT_PATTERNS = {
      auth: /auth|login|logon|\bsign_?in\b|session|jwt|oauth|sso|password|passwd|credential|apikey|api_key|token|mfa|otp|2fa/i,
      payments: /payment|billing|stripe|checkout|card|invoice|charge|paypal|braintree|refund|payout|wallet|iban|ledger/i,
      pii: /\b(user|users|profile|customer|patient|member)s?\b|ssn|social_security|email|address|birth|dob|phone|passport|kyc|medical|health|gdpr|pii/i
    };
    PASSWORD = /pass(word|wd)?\b|pwd|passphrase|credential/i;
    SECURITY = /token|sign|signature|verify|auth|session|secret|hmac|csrf|nonce|api_?key|otp|reset|nonce|cookie|webhook/i;
    NON_SECURITY = /etag|cache|checksum|fingerprint|dedupe|dedup|content[-_]?hash|file_?hash|filename|gravatar|avatar|cache_?key|bucket|shard|partition|color|colour/i;
    EXTERNAL = /x-hub-signature\b|x-twilio-signature|x-slack-signature|x-shopify-hmac|sendgrid|mailgun|aws4|oauth_signature|hmac-sha1|\bpartners?\b|third[- ]part(y|ies)|\boutgoing\b/i;
    TOKEN_WORDS = /token|secret|password|passwd|pwd|key|nonce|salt|otp|pin|session|csrf|reset|invite|verification|verify|code|auth|api|uuid|guid|id\b|ident/i;
  }
});

// src/engine/source.ts
import { createHash } from "node:crypto";
function stripComments(src2, lang) {
  const s = SYNTAX[lang];
  const out = src2.split("");
  let i = 0;
  const blank = (from, to) => {
    for (let k = from; k < to && k < out.length; k++) if (out[k] !== "\n") out[k] = " ";
  };
  while (i < src2.length) {
    const ch = src2[i];
    if (s.triple && (src2.startsWith('"""', i) || src2.startsWith("'''", i))) {
      const q = src2.slice(i, i + 3);
      const end = src2.indexOf(q, i + 3);
      i = end === -1 ? src2.length : end + 3;
      continue;
    }
    if (s.quotes.includes(ch)) {
      i = skipString(src2, i, ch, isVerbatim(s, src2, i));
      continue;
    }
    const lc = s.line.find((m) => src2.startsWith(m, i));
    if (lc) {
      const end = src2.indexOf("\n", i);
      const stop = end === -1 ? src2.length : end;
      blank(i, stop);
      i = stop;
      continue;
    }
    if (s.block && src2.startsWith(s.block[0], i)) {
      const end = src2.indexOf(s.block[1], i + s.block[0].length);
      const stop = end === -1 ? src2.length : end + s.block[1].length;
      blank(i, stop);
      i = stop;
      continue;
    }
    i++;
  }
  return out.join("");
}
function skipString(src2, i, q, verbatim = false) {
  let k = i + 1;
  if (verbatim) {
    while (k < src2.length) {
      if (src2[k] === q) {
        if (src2[k + 1] === q) {
          k += 2;
          continue;
        }
        return k + 1;
      }
      k++;
    }
    return k;
  }
  while (k < src2.length) {
    const c = src2[k];
    if (c === "\\" && q !== "`") {
      k += 2;
      continue;
    }
    if (c === "\\" && q === "`") {
      k += 2;
      continue;
    }
    if (c === q) return k + 1;
    if (c === "\n" && q !== "`") return k;
    k++;
  }
  return k;
}
function matchBracket(src2, open2, lang) {
  const s = SYNTAX[lang];
  const stack = [];
  let i = open2;
  while (i < src2.length) {
    const ch = src2[i];
    if (s.triple && (src2.startsWith('"""', i) || src2.startsWith("'''", i))) {
      const q = src2.slice(i, i + 3);
      const end = src2.indexOf(q, i + 3);
      i = end === -1 ? src2.length : end + 3;
      continue;
    }
    if (s.quotes.includes(ch)) {
      i = skipString(src2, i, ch, isVerbatim(s, src2, i));
      continue;
    }
    const lc = s.line.find((m) => src2.startsWith(m, i));
    if (lc) {
      const end = src2.indexOf("\n", i);
      i = end === -1 ? src2.length : end;
      continue;
    }
    if (s.block && src2.startsWith(s.block[0], i)) {
      const end = src2.indexOf(s.block[1], i + 2);
      i = end === -1 ? src2.length : end + 2;
      continue;
    }
    if (PAIRS[ch]) stack.push(PAIRS[ch]);
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (stack.pop() !== ch) return -1;
      if (stack.length === 0) return i;
    }
    i++;
  }
  return -1;
}
function splitArgs(src2, open2, close, lang) {
  const args = [];
  let start = open2 + 1;
  let i = open2 + 1;
  const s = SYNTAX[lang];
  while (i < close) {
    const ch = src2[i];
    if (s.quotes.includes(ch)) {
      i = skipString(src2, i, ch, isVerbatim(s, src2, i));
      continue;
    }
    if (PAIRS[ch]) {
      const m = matchBracket(src2, i, lang);
      if (m === -1) return args;
      i = m + 1;
      continue;
    }
    if (ch === ",") {
      args.push([start, i]);
      start = i + 1;
    }
    i++;
  }
  if (src2.slice(start, close).trim()) args.push([start, close]);
  return args;
}
function lineOf(src2, offset) {
  let n = 1;
  for (let i = 0; i < offset && i < src2.length; i++) if (src2.charCodeAt(i) === 10) n++;
  return n;
}
function lineText(src2, line) {
  return src2.split("\n")[line - 1] ?? "";
}
function window(src2, line, before = 6, after = 6) {
  const lines7 = src2.split("\n");
  return lines7.slice(Math.max(0, line - 1 - before), line + after).join("\n");
}
function isCryptoVocabulary(body) {
  if (body.length > 300 || !/^[\w.:+!@/-]+$/.test(body)) return false;
  return body.split(/[-_:.+!@/]+/).filter(Boolean).every((w) => CRYPTO_WORD.test(w));
}
function maskLine(line) {
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(line)) return line.replace(/\S.*$/, "[private key]");
  if (/^\s*[A-Za-z0-9+/=_-]{40,}\s*$/.test(line)) return line.replace(/\S+/, "[redacted]");
  return line.replace(/(["'`])((?:\\.|(?!\1).){8,}?)\1/g, (m, q, body) => isCryptoVocabulary(body) ? m : `${q}${"*".repeat(Math.min(8, body.length))}${q}`).replace(SECRET_SHAPES, "********");
}
function maskSnippet(line) {
  const masked = maskLine(line);
  const t = masked.trim();
  return t.length > 200 ? `${t.slice(0, 197)}...` : t;
}
function fingerprint(...parts) {
  return createHash("sha256").update(parts.join("\0")).digest("hex").slice(0, 24);
}
var SYNTAX, isVerbatim, PAIRS, CRYPTO_WORD, SECRET_SHAPES, maskBlock;
var init_source = __esm({
  "src/engine/source.ts"() {
    "use strict";
    SYNTAX = {
      js: { line: ["//"], block: ["/*", "*/"], quotes: ["'", '"', "`"], triple: false },
      go: { line: ["//"], block: ["/*", "*/"], quotes: ['"', "`", "'"], triple: false },
      python: { line: ["#"], block: null, quotes: ["'", '"'], triple: true },
      java: { line: ["//"], block: ["/*", "*/"], quotes: ['"', "'"], triple: true },
      csharp: { line: ["//"], block: ["/*", "*/"], quotes: ['"', "'"], triple: true, verbatim: true },
      nginx: { line: ["#"], block: null, quotes: ["'", '"'], triple: false },
      apache: { line: ["#"], block: null, quotes: ['"'], triple: false },
      caddy: { line: ["#"], block: null, quotes: ['"', "`"], triple: false },
      dockerfile: { line: ["#"], block: null, quotes: [], triple: false },
      openssl: { line: ["#"], block: null, quotes: [], triple: false },
      lockfile: { line: [], block: null, quotes: [], triple: false }
    };
    isVerbatim = (s, src2, i) => !!s.verbatim && src2[i] === '"' && (src2[i - 1] === "@" || src2[i - 1] === "$" && src2[i - 2] === "@");
    PAIRS = { "(": ")", "[": "]", "{": "}" };
    CRYPTO_WORD = /^(md5|sha\d*|aes\d*|des|des3|ede3?|rc4|ecb|gcm|cbc|ctr|ccm|hex|base64|base64url|utf-?8|ascii|latin1|binary|rsa|pss|ec|ecdsa|ecdhe?|ed25519|x25519|x25519mlkem768|mlkem768|prime256v1|secp\d+r1|p\d+|tls|tlsv1|ssl|sslv3|hs\d+|rs\d+|es\d+|ps\d+|none|auto|crypto|node|jsonwebtoken|jwt|pkcs\d*|spki|pem|der|chacha20|poly1305|aead|null|anull|enull|high|medium|low|export|psk|sha256|sha384|with|method|server|client|nopadding|pkcs\d*padding|oaepwithsha\d*andmgf1padding|hmacmd5|hmacsha\d*|tlsv1|\d+)$/i;
    SECRET_SHAPES = /gh[opsu]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{10,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}/g;
    maskBlock = (text) => text.split("\n").map(maskLine).join("\n");
  }
});

// src/engine/facts.ts
import { dirname, posix as posix2 } from "node:path";
function nearest(map, path) {
  let d = dirOf(path);
  for (; ; ) {
    if (d in map) return map[d];
    if (d === "") return null;
    const up = posix2.dirname(d);
    d = up === "." ? "" : up;
  }
}
function nodeMajorFromRange(range) {
  const m = range.match(/(\d+)/);
  return m ? Number(m[1]) : null;
}
function dotnetMajor(tfm) {
  const core = tfm.match(/^net(?:coreapp)?(\d+)\.\d/i);
  if (core) return Number(core[1]);
  if (/^net(standard)?\d/i.test(tfm)) return 0;
  return null;
}
function collectFacts(files, facts) {
  const out = { nodeMajorByDir: {}, goMinorByDir: {}, dotnetByDir: {}, goJwtByDir: {}, caddyVersion: null, jwtAlgs: { js: [], python: [], go: [] }, dependencies: [] };
  for (const f of facts) {
    const dir = dirOf(f.path);
    const name = posix2.basename(f.path);
    if (name === "package.json") {
      try {
        const pkg = JSON.parse(f.content);
        if (pkg.engines?.node) setMin(out.nodeMajorByDir, dir, nodeMajorFromRange(pkg.engines.node));
      } catch {
      }
    } else if (name === ".nvmrc" || name === ".node-version") {
      setMin(out.nodeMajorByDir, dir, nodeMajorFromRange(f.content.trim().replace(/^v/, "")));
    } else if (name.endsWith(".csproj")) {
      const tfm = f.content.match(/<TargetFrameworks?>\s*([^<]+)<\/TargetFrameworks?>/);
      for (const t of tfm?.[1].split(";").map((x) => x.trim()).filter(Boolean) ?? []) setMin(out.dotnetByDir, dir, dotnetMajor(t));
    } else if (name === "go.mod") {
      const go = f.content.match(/^go\s+1\.(\d+)/m);
      if (go) out.goMinorByDir[dir] = Number(go[1]);
      const jwt = f.content.match(/github\.com\/golang-jwt\/jwt(\/v\d+)?/);
      if (jwt) out.goJwtByDir[dir] = jwt[0];
    }
  }
  for (const f of files) {
    const dir = dirOf(f.path);
    if (f.language === "dockerfile") {
      for (const m of f.content.matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?(?:\S+\/)?node:(\d+)/gim)) setMin(out.nodeMajorByDir, dir, Number(m[1]));
      const caddy = f.content.match(/^\s*FROM\s+(?:\S+\/)?caddy:(\d+\.\d+)/im);
      if (caddy) out.caddyVersion = caddy[1];
    } else if (f.language === "lockfile") {
      out.dependencies.push(...parseLockfile(f));
    } else if (f.language === "js") {
      const code2 = stripComments(f.content, "js");
      for (const m of code2.matchAll(/\balgorithm\s*:\s*['"]((?:HS|RS|ES|PS)\d{3}|EdDSA)['"]/g)) out.jwtAlgs.js.push(m[1]);
    } else if (f.language === "python") {
      const code2 = stripComments(f.content, "python");
      for (const m of code2.matchAll(/\bjwt\.encode\s*\([^)]*algorithm\s*=\s*['"]((?:HS|RS|ES|PS)\d{3}|EdDSA)['"]/g)) out.jwtAlgs.python.push(m[1]);
    } else if (f.language === "go") {
      const code2 = stripComments(f.content, "go");
      for (const m of code2.matchAll(/jwt\.SigningMethod((?:HS|RS|ES|PS)\d{3}|EdDSA)\b/g)) out.jwtAlgs.go.push(m[1]);
    }
  }
  for (const k of ["js", "python", "go"]) out.jwtAlgs[k] = [...new Set(out.jwtAlgs[k])];
  return out;
}
function singleJwtAlg(facts, lang) {
  const algs = facts.jwtAlgs[lang];
  return algs.length === 1 ? algs[0] : null;
}
var dirOf, setMin;
var init_facts = __esm({
  "src/engine/facts.ts"() {
    "use strict";
    init_deps();
    init_source();
    dirOf = (p) => {
      const d = dirname(p);
      return d === "." ? "" : d;
    };
    setMin = (map, dir, v) => {
      if (v == null || Number.isNaN(v)) return;
      map[dir] = dir in map ? Math.min(map[dir], v) : v;
    };
  }
});

// src/engine/files.ts
import { lstat, readdir, readFile } from "node:fs/promises";
import { basename, join, relative, sep } from "node:path";
function isTestPath(path) {
  return /(^|\/)(tests?|__tests__|spec|e2e)\//i.test(path) || /(^|\/)[\w.-]+\.Tests?\//.test(path) || /(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|(^|\/)test_[^/]*\.py|_test\.py|conftest\.py|Tests?\.(java|cs))$/i.test(path);
}
function classifyPath(path) {
  const name = basename(path);
  if (LOCKFILES.has(name) || /^requirements[\w.-]*\.txt$/i.test(name)) return "lockfile";
  if (FACT_FILES.has(name) || /\.csproj$/.test(name)) return "fact";
  if (/\.d\.ts$|\.min\.js$/.test(name)) return null;
  if (/\.(m?js|cjs|jsx|ts|tsx|mts|cts)$/.test(name)) return "js";
  if (/\.py$/.test(name)) return "python";
  if (/\.go$/.test(name)) return "go";
  if (/\.java$/.test(name)) return "java";
  if (/\.cs$/.test(name)) return "csharp";
  if (/^Caddyfile([.-].*)?$|\.caddyfile$/i.test(name)) return "caddy";
  if (/^(Dockerfile|Containerfile)([.-].*)?$|\.dockerfile$/i.test(name)) return "dockerfile";
  if (/^openssl.*\.cnf$|\.cnf$/i.test(name)) return "openssl";
  if (/^(httpd|apache2|ssl)\.conf$/.test(name)) return "apache";
  if (/^nginx\.conf$/.test(name)) return "nginx";
  if (/\.conf$/.test(name) || /(^|\/)(sites-available|sites-enabled|conf\.d|nginx)\//.test(path)) return "conf";
  return null;
}
function classifyConf(content) {
  if (/<VirtualHost|^\s*SSLEngine\b|^\s*SSLProtocol\b/m.test(content)) return "apache";
  if (/^\s*ssl_\w+\s|^\s*server\s*\{|^\s*http\s*\{|^\s*listen\s+\d+/m.test(content)) return "nginx";
  return null;
}
function scanBudget(rel) {
  const parts = rel.split("/");
  for (const p of parts.slice(0, -1)) if (SKIP_DIRS.has(p) || p.startsWith(".") && p !== ".github") return null;
  const kind = classifyPath(rel);
  if (!kind) return null;
  if (kind !== "lockfile" && kind !== "fact" && isTestPath(rel)) return null;
  return kind === "lockfile" ? LIMITS.maxLockfileBytes : LIMITS.maxFileBytes;
}
async function walkRepo(root) {
  const files = [];
  const facts = [];
  let skipped = 0;
  let total = 0;
  let seen = 0;
  async function visit(dir) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (seen >= LIMITS.maxFiles) return;
      const abs = join(dir, e.name);
      const st = await lstat(abs).catch(() => null);
      if (!st || st.isSymbolicLink()) {
        skipped++;
        continue;
      }
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || e.name.startsWith(".") && e.name !== ".github") continue;
        await visit(abs);
        continue;
      }
      if (!st.isFile()) continue;
      const rel = relative(root, abs).split(sep).join("/");
      const kind = classifyPath(rel);
      if (!kind) continue;
      seen++;
      const cap = kind === "lockfile" ? LIMITS.maxLockfileBytes : LIMITS.maxFileBytes;
      if (st.size > cap || total + st.size > LIMITS.maxTotalBytes) {
        skipped++;
        continue;
      }
      const buf = await readFile(abs);
      if (buf.subarray(0, 8192).includes(0)) {
        skipped++;
        continue;
      }
      total += st.size;
      const content = buf.toString("utf8");
      if (kind === "fact") {
        facts.push({ path: rel, content, language: "lockfile" });
        continue;
      }
      if (basename(rel) === "go.mod") facts.push({ path: rel, content, language: "lockfile" });
      const language = kind === "conf" ? classifyConf(content) : kind;
      if (!language) continue;
      if (language !== "lockfile" && isTestPath(rel)) continue;
      files.push({ path: rel, content, language });
    }
  }
  await visit(root);
  return { files, facts, scanned: files.length, skipped };
}
var LIMITS, SKIP_DIRS, LOCKFILES, FACT_FILES;
var init_files = __esm({
  "src/engine/files.ts"() {
    "use strict";
    LIMITS = { maxFiles: 2e4, maxFileBytes: 512 * 1024, maxTotalBytes: 100 * 1024 * 1024, maxLockfileBytes: 8 * 1024 * 1024 };
    SKIP_DIRS = /* @__PURE__ */ new Set([
      "node_modules",
      ".git",
      "vendor",
      "dist",
      "build",
      ".next",
      "out",
      "coverage",
      "__pycache__",
      ".venv",
      "venv",
      "env",
      "site-packages",
      "third_party",
      "third-party",
      "testdata",
      "fixtures",
      "__fixtures__",
      "obj",
      ".terraform",
      "bower_components",
      ".yarn",
      ".pnpm-store",
      "target"
    ]);
    LOCKFILES = /* @__PURE__ */ new Set(["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "go.mod"]);
    FACT_FILES = /* @__PURE__ */ new Set(["package.json", ".nvmrc", ".node-version", "go.mod"]);
  }
});

// src/engine/assets.ts
function weakCipherList(list) {
  return list.split(/[:\s,]+/).filter((t) => t && !t.startsWith("!") && !t.startsWith("-") && WEAK_CIPHER_TOKEN.test(`:${t}:`));
}
function normTlsVersion(raw) {
  const v = raw.trim();
  if (/ssl/i.test(v)) return v.replace(/^ssl\s*v?/i, "SSLv").replace("SSL30", "SSLv3");
  const m = v.replace(/^(tls\s*v?|tls)/i, "").replace("_", ".").match(/^(\d)(?:\.?(\d))?/);
  return m ? `${m[1]}.${m[2] ?? "0"}` : v;
}
var hash, ASSET, WEAK_CIPHER_TOKEN, MOZILLA_INTERMEDIATE;
var init_assets = __esm({
  "src/engine/assets.ts"() {
    "use strict";
    hash = (name, q, parameterSet) => ({
      name,
      assetType: "algorithm",
      primitive: "hash",
      functions: ["digest"],
      nistQuantumLevel: q,
      parameterSet
    });
    ASSET = {
      md5: hash("MD5", 0, "128"),
      sha1: hash("SHA-1", 0, "160"),
      hmacMd5: { name: "HMAC-MD5", assetType: "algorithm", primitive: "mac", functions: ["tag"], nistQuantumLevel: 0 },
      hmacSha1: { name: "HMAC-SHA1", assetType: "algorithm", primitive: "mac", functions: ["tag"], nistQuantumLevel: 1 },
      aesEcb: (bits) => ({ name: `AES-${bits}-ECB`, assetType: "algorithm", primitive: "block-cipher", mode: "ecb", parameterSet: String(bits), functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 }),
      aesEcbAnySize: { name: "AES-ECB", assetType: "algorithm", primitive: "block-cipher", mode: "ecb", functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 },
      rc2: { name: "RC2", assetType: "algorithm", primitive: "block-cipher", functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 },
      aesUnknownIv: { name: "AES (EVP_BytesToKey, no IV)", assetType: "algorithm", primitive: "block-cipher", mode: "cbc", functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 },
      des: { name: "DES", assetType: "algorithm", primitive: "block-cipher", parameterSet: "56", functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 },
      tdes: { name: "3DES", assetType: "algorithm", primitive: "block-cipher", parameterSet: "168", functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 },
      rc4: { name: "RC4", assetType: "algorithm", primitive: "stream-cipher", functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 },
      blowfish: { name: "Blowfish", assetType: "algorithm", primitive: "block-cipher", functions: ["encrypt", "decrypt"], nistQuantumLevel: 0 },
      prng: { name: "Non-cryptographic PRNG", assetType: "algorithm", primitive: "drbg", functions: ["generate"], nistQuantumLevel: 0 },
      rsa: (bits) => ({ name: bits ? `RSA-${bits}` : "RSA", assetType: "algorithm", primitive: "pke", parameterSet: bits ? String(bits) : void 0, functions: ["keygen", "encrypt", "decrypt", "sign", "verify"], nistQuantumLevel: 0 }),
      ecdsa: { name: "ECDSA", assetType: "algorithm", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: 0 },
      ecdh: { name: "ECDH", assetType: "algorithm", primitive: "key-agree", functions: ["keygen"], nistQuantumLevel: 0 },
      eddsa: { name: "EdDSA", assetType: "algorithm", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: 0 },
      dsa: { name: "DSA", assetType: "algorithm", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: 0 },
      dh: { name: "DH", assetType: "algorithm", primitive: "key-agree", functions: ["keygen"], nistQuantumLevel: 0 },
      x25519: { name: "X25519", assetType: "algorithm", primitive: "key-agree", parameterSet: "255", functions: ["keygen"], nistQuantumLevel: 0 },
      hybridKex: { name: "X25519MLKEM768", assetType: "algorithm", primitive: "kem", parameterSet: "768", functions: ["encapsulate", "decapsulate"], nistQuantumLevel: 3 },
      jwtNone: { name: "JWT alg none", assetType: "algorithm", primitive: "signature", functions: ["verify"], nistQuantumLevel: 0 },
      jwtHmac: (alg = "HS256") => ({ name: `JWT ${alg}`, assetType: "algorithm", primitive: "mac", functions: ["tag"], nistQuantumLevel: 1 }),
      jwtAsym: (alg) => ({ name: `JWT ${alg}`, assetType: "algorithm", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: 0 }),
      tls: (raw) => {
        const version = normTlsVersion(raw);
        return { name: version.startsWith("SSL") ? version : `TLS ${version}`, assetType: "protocol", protocol: { type: "tls", version }, nistQuantumLevel: 0 };
      },
      tlsCiphers: { name: "TLS cipher suite list", assetType: "protocol", protocol: { type: "tls" } },
      tlsGroups: { name: "TLS key exchange groups", assetType: "protocol", protocol: { type: "tls" }, primitive: "key-agree", nistQuantumLevel: 0 },
      certKey: { name: "TLS certificate key", assetType: "related-crypto-material", nistQuantumLevel: 0 }
    };
    WEAK_CIPHER_TOKEN = /(^|[:\s,_-])(RC4|DES|3DES|DES-CBC3|EDE3|MD5|NULL|EXPORT|EXP|aNULL|eNULL|ADH|AECDH|RC2|IDEA|SEED|PSK)(?=$|[:\s,_-])/i;
    MOZILLA_INTERMEDIATE = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305";
  }
});

// src/engine/rules/config.ts
function tlsFinding(ruleId, offset, match, versions, fixId) {
  return { ruleId, category: "tls", tier: "broken", severity: "high", title: `Legacy TLS enabled (${versions.join(", ")})`, detail: TLS_DETAIL, offset, match, fix: codemod(fixId), asset: ASSET.tls(versions[0]) };
}
function cipherFinding(ruleId, offset, match, weak, fixId) {
  return { ruleId, category: "tls", tier: "broken", severity: "high", title: "Weak TLS cipher suites enabled", detail: `The cipher list enables ${weak.join(", ")}, which have practical attacks. The Mozilla intermediate list replaces it.`, offset, match, fix: codemod(fixId), asset: ASSET.tlsCiphers, data: { replacement: MOZILLA_INTERMEDIATE } };
}
function pqFinding(ruleId, offset, match, fixId, extra = "") {
  return { ruleId, category: "pq-kex", tier: "quantum", severity: "medium", title: "TLS key exchange excludes X25519MLKEM768", detail: PQ_DETAIL + extra, offset, match, fix: codemod(fixId), asset: ASSET.tlsGroups };
}
function nginxRules({ code: code2 }) {
  const out = [];
  for (const m of all(/^[ \t]*ssl_protocols\s+([^;]+);/m, code2)) {
    const legacy = m[1].trim().split(/\s+/).filter((v) => LEGACY.test(v));
    if (legacy.length) out.push(tlsFinding("nginx.tls-protocols", m.index, m[0].trim(), legacy, "nginx.tls-protocols"));
  }
  for (const m of all(/^[ \t]*ssl_ciphers\s+['"]?([^;'"]+)['"]?\s*;/m, code2)) {
    const weak = weakCipherList(m[1]);
    if (weak.length) out.push(cipherFinding("nginx.tls-ciphers", m.index, m[0].trim(), weak, "nginx.tls-ciphers"));
  }
  for (const m of all(/^[ \t]*ssl_ecdh_curve\s+([^;]+);/m, code2)) {
    const v = m[1].trim();
    if (v === "auto" || /mlkem/i.test(v)) continue;
    out.push(pqFinding("nginx.tls-no-hybrid-pq", m.index, m[0].trim(), "nginx.tls-hybrid-pq"));
  }
  for (const m of all(/^[ \t]*ssl_certificate\s+[^;]+;/m, code2)) out.push(certInventory("nginx.certificate", m.index, m[0].trim()));
  return out;
}
function apacheRules({ code: code2 }) {
  const out = [];
  for (const m of all(/^[ \t]*SSLProtocol\s+(.+)$/m, code2)) {
    const tokens = m[1].trim().split(/\s+/);
    const all_ = tokens.some((t) => /^\+?all$/i.test(t));
    const enabled = tokens.filter((t) => !t.startsWith("-")).map((t) => t.replace(/^\+/, ""));
    const disabled = new Set(tokens.filter((t) => t.startsWith("-")).map((t) => t.slice(1).toLowerCase()));
    const legacy = all_ ? ["TLSv1", "TLSv1.1"].filter((v) => !disabled.has(v.toLowerCase())) : enabled.filter((v) => LEGACY.test(v));
    if (legacy.length) out.push(tlsFinding("apache.tls-protocols", m.index, m[0].trim(), legacy, "apache.tls-protocols"));
  }
  for (const m of all(/^[ \t]*SSLCipherSuite\s+(?:(?:SSL|TLSv1\.3)\s+)?['"]?([^'"\n]+)['"]?/m, code2)) {
    const weak = weakCipherList(m[1]);
    if (weak.length) out.push(cipherFinding("apache.tls-ciphers", m.index, m[0].trim(), weak, "apache.tls-ciphers"));
  }
  for (const m of all(/^[ \t]*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(\S+)/m, code2)) {
    if (/mlkem/i.test(m[1])) continue;
    out.push(pqFinding("apache.tls-no-hybrid-pq", m.index, m[0].trim(), "config.remove-line"));
  }
  for (const m of all(/^[ \t]*SSLCertificateFile\s+\S+/m, code2)) out.push(certInventory("apache.certificate", m.index, m[0].trim()));
  return out;
}
function caddyRules({ code: code2, facts }) {
  const out = [];
  for (const m of all(/^[ \t]*protocols\s+(\S+)(?:\s+(\S+))?/m, code2)) {
    if (LEGACY.test(m[1])) out.push(tlsFinding("caddy.tls-protocols", m.index, m[0].trim(), [m[1]], "caddy.tls-protocols"));
  }
  for (const m of all(/^[ \t]*ciphers\s+(.+)$/m, code2)) {
    const weak = m[1].trim().split(/\s+/).filter((c) => /_RC4_|_3DES_|_CBC_SHA$/.test(c));
    if (weak.length) out.push(cipherFinding("caddy.tls-ciphers", m.index, m[0].trim(), weak, "caddy.tls-ciphers"));
  }
  for (const m of all(/^[ \t]*curves\s+(.+)$/m, code2)) {
    if (/x25519mlkem768/i.test(m[1])) continue;
    const modern = facts.caddyVersion != null && !versionLt(facts.caddyVersion, "2.10");
    out.push(pqFinding("caddy.tls-no-hybrid-pq", m.index, m[0].trim(), "caddy.tls-hybrid-pq", modern ? "" : " Caddy 2.10 and later enable it by default."));
  }
  return out;
}
function opensslRules({ code: code2 }) {
  const out = [];
  for (const m of all(/^[ \t]*MinProtocol\s*=\s*(SSLv3|TLSv1|TLSv1\.1)\s*$/m, code2)) out.push(tlsFinding("openssl.min-protocol", m.index, m[0].trim(), [m[1]], "openssl.min-protocol"));
  for (const m of all(/^[ \t]*CipherString\s*=\s*.*@SECLEVEL=[01]\b.*$/m, code2)) {
    out.push({ ruleId: "openssl.seclevel", category: "tls", tier: "broken", severity: "high", title: "OpenSSL security level lowered", detail: "SECLEVEL 0 or 1 re-enables SHA-1 signatures, small keys and legacy ciphers process-wide.", offset: m.index, match: m[0].trim(), fix: issue("Usually set to reach an old peer; confirm which peer before raising it."), asset: ASSET.tlsCiphers });
  }
  for (const m of all(/^[ \t]*(?:Groups|Curves)\s*=\s*(.+)$/m, code2)) {
    if (/mlkem/i.test(m[1])) continue;
    out.push(pqFinding("openssl.groups", m.index, m[0].trim(), "config.remove-line"));
  }
  return out;
}
function dockerfileRules({ code: code2 }) {
  const out = [];
  for (const m of all(/^\s*FROM\s+(?:--platform=\S+\s+)?(?:\S+\/)?node:(\d+)/im, code2)) {
    const major = Number(m[1]);
    if (major >= 24) continue;
    out.push({ ruleId: "docker.node-no-pq", category: "pq-kex", tier: "quantum", severity: "low", title: `Node ${major} image cannot negotiate X25519MLKEM768`, detail: "Node 24 and later ship OpenSSL 3.5+, which offers hybrid post-quantum key exchange by default.", offset: m.index, match: m[0].trim(), fix: issue("Runtime upgrade; test the app on Node 24 first."), asset: ASSET.tlsGroups });
  }
  for (const m of all(/^\s*FROM\s+(?:--platform=\S+\s+)?(?:\S+\/)?golang:1\.(\d+)/im, code2)) {
    const minor = Number(m[1]);
    if (minor >= 24) continue;
    out.push({ ruleId: "docker.go-no-pq", category: "pq-kex", tier: "quantum", severity: "low", title: `Go 1.${minor} image lacks X25519MLKEM768`, detail: "Go 1.24 and later enable hybrid post-quantum key exchange by default.", offset: m.index, match: m[0].trim(), fix: issue("Toolchain upgrade."), asset: ASSET.tlsGroups });
  }
  for (const m of all(/NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/, code2)) {
    out.push({ ruleId: "docker.tls-no-verify", category: "tls", tier: "broken", severity: "high", title: "TLS verification disabled for the whole container", detail: "NODE_TLS_REJECT_UNAUTHORIZED=0 disables certificate checks for every outbound connection.", offset: m.index, match: m[0], fix: issue("Supply the internal CA with NODE_EXTRA_CA_CERTS instead."), asset: ASSET.certKey });
  }
  for (const m of all(/--tls-min-v1\.[01]\b/, code2)) {
    out.push({ ...tlsFinding("docker.node-tls-min", m.index, m[0], [m[0].slice(-3)], "config.tls-min-flag") });
  }
  for (const m of all(/\bopenssl\s+(?:genrsa\b[^\n&|;]*?\s(\d{3,4})\b|req\b[^\n&|;]*?-newkey\s+rsa:(\d{3,4})\b)/, code2)) {
    const bits = Number(m[1] ?? m[2]);
    if (bits >= 2048) continue;
    out.push({ ruleId: "docker.rsa-small-key", category: "rsa-key-size", tier: "broken", severity: "high", title: `RSA key generated with ${bits} bits`, detail: "RSA keys under 2048 bits are below every current standard. Use 3072.", offset: m.index, match: m[0], fix: codemod("config.rsa-bits"), asset: ASSET.rsa(bits), data: { bits } });
  }
  return out;
}
function certInventory(ruleId, offset, match) {
  return { ruleId, category: "asymmetric", tier: "quantum", severity: "info", title: "TLS certificate (RSA or ECDSA key)", detail: "Server certificates use RSA or ECDSA, which a large quantum computer breaks. Inventory item: post-quantum certificates are not yet issued by public CAs.", offset, match, fix: none, asset: ASSET.certKey };
}
var LEGACY, TLS_DETAIL, PQ_DETAIL;
var init_config = __esm({
  "src/engine/rules/config.ts"() {
    "use strict";
    init_assets();
    init_util();
    LEGACY = /^(SSLv2|SSLv3|TLSv1|TLSv1\.1|tls1\.0|tls1\.1)$/i;
    TLS_DETAIL = "TLS 1.0 and 1.1 are deprecated (RFC 8996) and disallowed by NIST SP 800-52r2 and PCI DSS. Every browser from the last decade speaks TLS 1.2.";
    PQ_DETAIL = "The key exchange groups are pinned to classical curves, which rules out X25519MLKEM768. Recorded traffic can be decrypted once a large quantum computer exists. Removing the pin lets the TLS library use its defaults, which include the hybrid group on OpenSSL 3.5+ (and stay classical, but working, on older builds).";
  }
});

// src/engine/rules/hash.ts
function weakHashFinding(opts) {
  const { prefix: prefix2, offset, match, alg, hmac, around } = opts;
  const name = alg === "md5" ? "MD5" : "SHA-1";
  const use = hashUse(around);
  const asset = hmac ? alg === "md5" ? ASSET.hmacMd5 : ASSET.hmacSha1 : alg === "md5" ? ASSET.md5 : ASSET.sha1;
  const base = { category: "weak-hash", offset, match, asset, data: { alg, hmac } };
  if (use === "non-security") {
    return { ...base, ruleId: `${prefix2}.weak-hash.non-security`, tier: "exposed", severity: "info", title: `${name} used for a non-security purpose`, detail: "Fine for checksums and cache keys.", fix: none };
  }
  return {
    ...base,
    ruleId: hmac ? `${prefix2}.weak-hmac` : use === "password" ? `${prefix2}.weak-hash.password` : `${prefix2}.weak-hash`,
    tier: hmac ? "exposed" : "broken",
    severity: hmac ? "medium" : use === "password" ? "critical" : use === "security" ? "high" : "medium",
    title: hmac ? `HMAC-${alg === "md5" ? "MD5" : "SHA1"} signature` : use === "password" ? `Passwords hashed with ${name}` : `${name} used for security`,
    detail: hmac ? `HMAC with ${name} is deprecated by NIST. HMAC-SHA256 is the drop-in replacement when this code both creates and checks the signature.` : use === "password" ? `${name} is fast, so stolen password hashes crack quickly. ${opts.passwordFix}` : `${name} has practical collision attacks. Anything that relies on it to be unforgeable can be attacked today.`,
    fix: use === "password" ? issue(PASSWORD_MIGRATION) : use === "integrity-external" ? issue("The digest format is defined by another service.") : use === "security" || hmac ? codemod(opts.codemodId) : issue("Could not tell what this hash protects. If the digest is stored, changing it needs a migration.")
  };
}
var ASYMMETRIC_DETAIL;
var init_hash = __esm({
  "src/engine/rules/hash.ts"() {
    "use strict";
    init_assets();
    init_context();
    init_util();
    ASYMMETRIC_DETAIL = "RSA and elliptic-curve cryptography will be broken by a large quantum computer. Inventory item: plan the move to ML-KEM and ML-DSA for whatever protects long-lived data.";
  }
});

// src/engine/rules/csharp.ts
function csharpRules({ file, code: code2 }) {
  const out = [];
  const src2 = file.content;
  const around = (off, b = 6, a = 6) => window(src2, lineOf(src2, off), b, a);
  const hash2 = (offset, match, alg, hmac) => out.push(weakHashFinding({ prefix: "csharp", offset, match, alg, hmac, around: around(offset), codemodId: "csharp.hash-upgrade", passwordFix: "Use Rfc2898DeriveBytes.Pbkdf2 with SHA-256 and 600,000 iterations, or ASP.NET Core Identity's PasswordHasher, and rehash on next login." }));
  for (const m of all(/\b(MD5|SHA1)\.(?:Create|HashData|HashDataAsync)\s*\(/, code2)) hash2(m.index, m[0], m[1] === "MD5" ? "md5" : "sha1", false);
  for (const m of all(/\bnew\s+(MD5CryptoServiceProvider|MD5Cng|SHA1CryptoServiceProvider|SHA1Managed|SHA1Cng)\s*\(/, code2)) hash2(m.index, m[0], m[1].startsWith("MD5") ? "md5" : "sha1", false);
  for (const m of all(/\b(?:new\s+HMAC(MD5|SHA1)\s*\(|HMAC(MD5|SHA1)\.HashData\s*\()/, code2)) hash2(m.index, m[0], (m[1] ?? m[2]) === "MD5" ? "md5" : "sha1", true);
  for (const m of all(/\bMode\s*=\s*CipherMode\.ECB\b/, code2)) {
    const before = code2.slice(Math.max(0, m.index - 600), m.index);
    if (LEGACY_FACTORY.test(before)) continue;
    const isAes = AES_FACTORY.test(before);
    out.push({
      ruleId: "csharp.cipher-ecb",
      category: "weak-cipher",
      tier: "broken",
      severity: "high",
      title: "AES in ECB mode",
      detail: "ECB encrypts equal blocks to equal ciphertext, so patterns in the data show through, and nothing detects tampering. Use AesGcm with a random 12-byte nonce.",
      offset: m.index,
      match: m[0],
      fix: isAes ? codemod("csharp.cipher-gcm") : issue("Could not find which cipher object is set to ECB."),
      asset: ASSET.aesEcbAnySize
    });
  }
  for (const m of all(/\.(EncryptEcb|DecryptEcb)\s*\(/, code2)) {
    out.push({ ruleId: "csharp.cipher-ecb-oneshot", category: "weak-cipher", tier: "broken", severity: "high", title: `${m[1]} uses ECB mode`, detail: "ECB encrypts equal blocks to equal ciphertext and nothing detects tampering. Use AesGcm.", offset: m.index, match: m[0], fix: issue("The one-shot ECB API carries no nonce or tag, so the ciphertext format must change; needs a re-encryption plan."), asset: ASSET.aesEcbAnySize });
  }
  for (const m of all(LEGACY_FACTORY, code2)) {
    const name = m[1] ?? m[2];
    const asset = name.startsWith("Triple") ? ASSET.tdes : name.startsWith("RC2") ? ASSET.rc2 : ASSET.des;
    out.push({ ruleId: "csharp.legacy-cipher", category: "weak-cipher", tier: "broken", severity: "high", title: `${asset.name} encryption`, detail: `${asset.name} is retired with practical attacks. Use AesGcm.`, offset: m.index, match: m[0], fix: issue("The key is not an AES key, so moving to AES-GCM needs a new key and a re-encryption plan for stored data."), asset });
  }
  for (const m of all(PROTOCOL_CHAIN, code2)) {
    const members = [...m[0].matchAll(/\.(\w+)/g)].map((x) => x[1]);
    const weak = members.filter((x) => WEAK_MEMBERS.has(x));
    if (!weak.length) continue;
    out.push({
      ruleId: "csharp.tls-protocols",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: `${m[1]} allows ${weak.map((w) => w === "Default" ? "Default (SSL 3 and TLS 1.0)" : w).join(", ")}`,
      detail: "TLS 1.0, 1.1 and SSL are deprecated (RFC 8996) and disallowed by NIST SP 800-52r2. Allow TLS 1.2 and 1.3 only.",
      offset: m.index,
      match: m[0],
      fix: codemod("csharp.tls-protocols"),
      asset: ASSET.tls(MEMBER_VERSION[weak[0]])
    });
  }
  for (const m of all(/\b(?:RSA\.Create|new\s+RSACryptoServiceProvider)\s*\(\s*(\d*)\s*\)|\bKeySize\s*=\s*(\d+)\s*;/, code2)) {
    const bits = Number(m[1] || m[2]) || void 0;
    if (m[2] !== void 0 && !/rsa/i.test(around(m.index, 3, 0))) continue;
    if (bits && bits < 2048) out.push({ ruleId: "csharp.rsa-small-key", category: "rsa-key-size", tier: "broken", severity: "high", title: `RSA key generated with ${bits} bits`, detail: "RSA keys under 2048 bits are below every current standard. New keys should be 3072 bits.", offset: m.index, match: m[0], fix: codemod("csharp.rsa-key-size"), asset: ASSET.rsa(bits), data: { bits } });
    if (m[2] === void 0) out.push(inventory(m.index, m[0], ASSET.rsa(bits), "RSA key"));
  }
  const inv = [
    [/\bECDsa\.Create\s*\(/, ASSET.ecdsa, "ECDSA key"],
    [/\bECDiffieHellman\.Create\s*\(/, ASSET.ecdh, "ECDH key agreement"],
    [/\bDSA\.Create\s*\(/, ASSET.dsa, "DSA key"]
  ];
  for (const [re, asset, title] of inv) for (const m of all(re, code2)) out.push(inventory(m.index, m[0], asset, title));
  return out;
  function inventory(offset, match, asset, title) {
    return { ruleId: "csharp.asymmetric", category: "asymmetric", tier: "quantum", severity: "low", title, detail: ASYMMETRIC_DETAIL, offset, match, fix: none, asset };
  }
}
var WEAK_MEMBERS, MEMBER_VERSION, AES_FACTORY, LEGACY_FACTORY, PROTOCOL_CHAIN;
var init_csharp = __esm({
  "src/engine/rules/csharp.ts"() {
    "use strict";
    init_assets();
    init_source();
    init_hash();
    init_util();
    WEAK_MEMBERS = /* @__PURE__ */ new Set(["Ssl2", "Ssl3", "Tls", "Tls11", "Default"]);
    MEMBER_VERSION = { Ssl2: "SSLv2", Ssl3: "SSLv3", Tls: "1.0", Tls11: "1.1", Default: "1.0" };
    AES_FACTORY = /\bnew\s+(?:AesManaged|AesCryptoServiceProvider|RijndaelManaged)\b|\bAes\.Create\s*\(/;
    LEGACY_FACTORY = /\b(?:new\s+(DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\s*\(|(DES|TripleDES|RC2)\.Create\s*\()/;
    PROTOCOL_CHAIN = /\b(SslProtocols|SecurityProtocolType)\.\w+(?:\s*\|\s*(?:SslProtocols|SecurityProtocolType)\.\w+)*/;
  }
});

// src/engine/rules/go.ts
function goRules({ file, code: code2, facts }) {
  const out = [];
  const src2 = file.content;
  const around = (off, b = 6, a = 6) => window(src2, lineOf(src2, off), b, a);
  const goMinor = nearest(facts.goMinorByDir, file.path);
  const jwtModule = nearest(facts.goJwtByDir, file.path);
  const imports = (path) => new RegExp(`"${path}"`).test(code2);
  for (const alg of ["md5", "sha1"]) {
    if (!imports(`crypto/${alg}`)) continue;
    for (const m of all(new RegExp(`\\b${alg}\\.(Sum|New)\\b`), code2)) {
      const line = src2.split("\n")[lineOf(src2, m.index) - 1] ?? "";
      const isHmac = /hmac\.New\s*\(/.test(line);
      const use = hashUse(around(m.index));
      const asset = isHmac ? alg === "md5" ? ASSET.hmacMd5 : ASSET.hmacSha1 : alg === "md5" ? ASSET.md5 : ASSET.sha1;
      const base = { category: "weak-hash", offset: m.index, match: m[0], asset, data: { alg, hmac: isHmac } };
      if (use === "non-security") {
        out.push({ ...base, ruleId: "go.weak-hash.non-security", tier: "exposed", severity: "info", title: `${alg.toUpperCase()} used for a non-security purpose`, detail: "Fine for checksums and cache keys.", fix: none });
        continue;
      }
      out.push({
        ...base,
        ruleId: isHmac ? "go.weak-hmac" : use === "password" ? "go.weak-hash.password" : "go.weak-hash",
        tier: isHmac ? "exposed" : "broken",
        severity: isHmac ? "medium" : use === "password" ? "critical" : use === "security" ? "high" : "medium",
        title: isHmac ? `HMAC-${alg.toUpperCase()} signature` : use === "password" ? `Passwords hashed with ${alg.toUpperCase()}` : `${alg.toUpperCase()} used for security`,
        detail: isHmac ? `HMAC with ${alg.toUpperCase()} is deprecated by NIST. HMAC-SHA256 is the drop-in replacement when this code both creates and checks the signature.` : use === "password" ? `${alg.toUpperCase()} is fast, so stolen password hashes crack quickly. Use golang.org/x/crypto/argon2 or bcrypt and rehash on next login.` : `${alg.toUpperCase()} has practical collision attacks. Anything that relies on it to be unforgeable can be attacked today.`,
        fix: use === "password" ? issue(PASSWORD_MIGRATION) : use === "integrity-external" ? issue("The digest format is defined by another service.") : use === "security" || isHmac ? codemod("go.hash-upgrade") : issue("Could not tell what this hash protects. If the digest is stored, changing it needs a migration.")
      });
    }
  }
  if (imports("math/rand") || imports("math/rand/v2")) {
    for (const m of all(/\brand\.(Intn|Int63|Int31n|Int|Read|Uint64|IntN|N)\s*\(/, code2)) {
      if (!isTokenContext(around(m.index, 6, 2))) continue;
      out.push({ ruleId: "go.math-rand-secret", category: "randomness", tier: "exposed", severity: "high", title: "math/rand used for a token or secret", detail: "math/rand is predictable. Tokens and keys need crypto/rand (rand.Read or rand.Text in Go 1.24+).", offset: m.index, match: m[0], fix: issue("Switching packages changes the API (crypto/rand returns errors); needs a manual rewrite."), asset: ASSET.prng });
    }
  }
  for (const m of all(/\bMinVersion\s*:\s*tls\.Version(SSL30|TLS10|TLS11)\b/, code2)) {
    const v = { SSL30: "SSLv3", TLS10: "1.0", TLS11: "1.1" }[m[1]] ?? m[1];
    out.push({ ruleId: "go.tls-min-version", category: "tls", tier: "broken", severity: "high", title: `TLS minimum version set to ${v}`, detail: "TLS 1.0 and 1.1 are deprecated (RFC 8996) and disallowed by NIST SP 800-52r2. Set MinVersion to tls.VersionTLS12.", offset: m.index, match: m[0], fix: codemod("go.tls-min-version"), asset: ASSET.tls(v) });
  }
  for (const m of all(/\bInsecureSkipVerify\s*:\s*true\b/, code2)) {
    out.push({ ruleId: "go.tls-no-verify", category: "tls", tier: "broken", severity: "high", title: "TLS certificate verification disabled", detail: "InsecureSkipVerify lets anyone on the network path impersonate the server. Load the right CA into RootCAs instead.", offset: m.index, match: m[0], fix: issue("Re-enabling verification needs the right CA pool."), asset: ASSET.certKey });
  }
  for (const m of all(/\bCipherSuites\s*:\s*\[\]uint16\s*\{/, code2)) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "go");
    if (close < 0) continue;
    const weak = code2.slice(open2 + 1, close).split(",").map((s) => s.trim()).filter((s) => WEAK_GO_SUITE.test(s));
    if (!weak.length) continue;
    out.push({ ruleId: "go.tls-weak-ciphers", category: "tls", tier: "broken", severity: "high", title: "Weak TLS cipher suites enabled", detail: `CipherSuites enables ${weak.join(", ")}. These have practical attacks.`, offset: m.index, match: m[0], fix: codemod("go.tls-ciphers"), asset: ASSET.tlsCiphers });
  }
  for (const m of all(/\bCurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{/, code2)) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "go");
    if (close < 0) continue;
    if (/X25519MLKEM768/.test(code2.slice(open2, close))) continue;
    out.push({
      ruleId: "go.tls-no-hybrid-pq",
      category: "pq-kex",
      tier: "quantum",
      severity: "medium",
      title: "TLS key exchange excludes X25519MLKEM768",
      detail: goMinor != null && goMinor >= 24 ? "CurvePreferences lists only classical curves, which turns off the hybrid post-quantum group Go 1.24+ would otherwise use. Recorded traffic can be decrypted once a large quantum computer exists." : "CurvePreferences lists only classical curves. Go 1.24 added X25519MLKEM768; removing the explicit list lets Go use its defaults, which include it on 1.24+.",
      offset: m.index,
      match: m[0],
      fix: codemod("go.tls-hybrid-pq"),
      asset: ASSET.tlsGroups,
      data: { goMinor: goMinor ?? 0 }
    });
  }
  for (const m of all(/tlsmlkem\s*=\s*0/, code2)) {
    out.push({ ruleId: "go.godebug-no-mlkem", category: "pq-kex", tier: "quantum", severity: "medium", title: "Hybrid post-quantum key exchange disabled by GODEBUG", detail: "tlsmlkem=0 turns off X25519MLKEM768.", offset: m.index, match: m[0], fix: issue("Usually set to work around a middlebox; confirm before removing."), asset: ASSET.tlsGroups });
  }
  for (const m of all(/\b(des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher|blowfish\.NewCipher)\s*\(/, code2)) {
    const asset = m[1].startsWith("rc4") ? ASSET.rc4 : m[1].includes("Triple") ? ASSET.tdes : m[1].startsWith("blowfish") ? ASSET.blowfish : ASSET.des;
    out.push({ ruleId: "go.legacy-cipher", category: "weak-cipher", tier: "broken", severity: "high", title: `${asset.name} encryption`, detail: `${asset.name} is retired with practical attacks. Use AES-256-GCM (cipher.NewGCM).`, offset: m.index, match: m[0], fix: issue("Changing the cipher changes the ciphertext format; stored data needs a migration plan."), asset });
  }
  for (const m of all(/\brsa\.GenerateKey\s*\(/, code2)) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "go");
    const args = close > 0 ? splitArgs(code2, open2, close, "go") : [];
    const bits = args[1] ? Number(code2.slice(args[1][0], args[1][1]).trim()) : NaN;
    if (Number.isFinite(bits) && bits < 2048) {
      out.push({ ruleId: "go.rsa-small-key", category: "rsa-key-size", tier: "broken", severity: "high", title: `RSA key generated with ${bits} bits`, detail: "RSA keys under 2048 bits are below every current standard (Go 1.24 refuses them by default). New keys should be 3072 bits.", offset: m.index, match: m[0] + bits, fix: codemod("go.rsa-key-size"), asset: ASSET.rsa(bits), data: { bits } });
    }
    out.push(inventory("go.asymmetric-keygen", m.index, m[0], ASSET.rsa(Number.isFinite(bits) ? bits : void 0), "RSA key generation"));
  }
  const inv = [
    [/\becdsa\.(?:GenerateKey|Sign|SignASN1)\s*\(/, ASSET.ecdsa, "ECDSA keys or signatures"],
    [/\becdh\.(?:P256|P384|P521|X25519)\s*\(\s*\)/, ASSET.ecdh, "ECDH key agreement"],
    [/\brsa\.(?:SignPKCS1v15|SignPSS|EncryptPKCS1v15|EncryptOAEP)\s*\(/, ASSET.rsa(), "RSA encryption or signature"],
    [/\bed25519\.GenerateKey\s*\(/, ASSET.eddsa, "Ed25519 signing key"],
    [/\btls\.LoadX509KeyPair\s*\(/, ASSET.certKey, "TLS certificate key"],
    [/jwt\.SigningMethod(?:RS|ES|PS)\d{3}\b/, ASSET.jwtAsym("RS/ES"), "JWT signed with an RSA or EC key"]
  ];
  for (const [re, asset, title] of inv) for (const m of all(re, code2)) out.push(inventory("go.asymmetric", m.index, m[0], asset, title));
  if (/"github\.com\/(?:golang-jwt\/jwt|dgrijalva\/jwt-go)(?:\/v\d+)?"/.test(code2)) {
    for (const m of all(/\bjwt\.SigningMethodNone\b|\bjwt\.UnsafeAllowNoneSignatureType\b/, code2)) {
      out.push({ ruleId: "go.jwt-alg-none", category: "jwt", tier: "broken", severity: "critical", title: "JWT accepts alg none", detail: "Accepting none lets anyone forge a token.", offset: m.index, match: m[0], fix: issue("Remove the none signing method and the unsafe constant."), asset: ASSET.jwtNone });
    }
    for (const m of all(/\bjwt\.(Parse|ParseWithClaims)\s*\(/, code2)) {
      const open2 = m.index + m[0].length - 1;
      const close = matchBracket(code2, open2, "go");
      if (close < 0) continue;
      const call = code2.slice(open2, close + 1);
      if (/WithValidMethods/.test(call)) continue;
      const keyfuncChecksMethod = /SigningMethod(HMAC|RSA|ECDSA|Ed25519)\b/.exec(call);
      const signAlg = singleJwtAlg(facts, "go");
      const alg = signAlg && (!keyfuncChecksMethod || keyfuncChecksMethod[1] === "HMAC" && signAlg.startsWith("HS") || keyfuncChecksMethod[1] === "RSA" && /^(RS|PS)/.test(signAlg) || keyfuncChecksMethod[1] === "ECDSA" && signAlg.startsWith("ES")) ? signAlg : null;
      const v5 = jwtModule === "github.com/golang-jwt/jwt/v5";
      out.push({
        ruleId: "go.jwt-unpinned",
        category: "jwt",
        tier: "exposed",
        severity: keyfuncChecksMethod ? "medium" : "high",
        title: "JWT parsed without jwt.WithValidMethods",
        detail: keyfuncChecksMethod ? "The key function checks the method family, but not the exact algorithm. jwt.WithValidMethods pins it and survives future edits to the key function." : "The parser trusts the algorithm named in the token header, which enables algorithm-confusion attacks. Pin the algorithm with jwt.WithValidMethods.",
        offset: m.index,
        match: m[0],
        fix: alg && v5 ? codemod("go.jwt-pin") : issue(v5 ? "Could not tell which single algorithm the app signs with." : "jwt.WithValidMethods needs golang-jwt v5; upgrade first."),
        asset: alg ? ASSET.jwtHmac(alg) : void 0,
        data: { alg: alg ?? "" }
      });
    }
  }
  return out;
  function inventory(ruleId, offset, match, asset, title) {
    return { ruleId, category: "asymmetric", tier: "quantum", severity: "low", title, detail: "RSA and elliptic-curve cryptography will be broken by a large quantum computer. Inventory item: Go 1.24+ ships crypto/mlkem for key exchange; plan the move for whatever protects long-lived data.", offset, match, fix: none, asset };
  }
}
var WEAK_GO_SUITE;
var init_go = __esm({
  "src/engine/rules/go.ts"() {
    "use strict";
    init_assets();
    init_context();
    init_facts();
    init_source();
    init_util();
    WEAK_GO_SUITE = /_RC4_|_3DES_|_DES_|_NULL_|_EXPORT_/;
  }
});

// src/engine/rules/java.ts
function javaRules({ file, code: code2 }) {
  const out = [];
  const src2 = file.content;
  const around = (off, b = 6, a = 6) => window(src2, lineOf(src2, off), b, a);
  for (const m of all(/\bCipher\.getInstance\s*\(\s*"([^"]+)"/, code2)) {
    const [alg = "", mode] = m[1].toUpperCase().split("/");
    if (alg === "RSA" || alg.startsWith("ECIES")) {
      out.push(inventory(m.index, m[0], alg === "RSA" ? ASSET.rsa() : ASSET.ecdh, `${alg} encryption`));
      continue;
    }
    if (LEGACY_CIPHER[alg]) {
      const asset = LEGACY_CIPHER[alg];
      out.push({ ruleId: "java.legacy-cipher", category: "weak-cipher", tier: "broken", severity: "high", title: `${asset.name} encryption`, detail: `${asset.name} is retired with practical attacks. Use AES/GCM/NoPadding.`, offset: m.index, match: m[0], fix: issue("The key is not an AES key, so moving to AES-GCM needs a new key and a re-encryption plan for stored data."), asset });
      continue;
    }
    if (alg === "AES" && (mode === void 0 || mode === "ECB")) {
      out.push({
        ruleId: "java.cipher-ecb",
        category: "weak-cipher",
        tier: "broken",
        severity: "high",
        title: mode ? "AES in ECB mode" : 'Cipher.getInstance("AES") defaults to ECB mode',
        detail: "ECB encrypts equal blocks to equal ciphertext, so patterns in the data show through, and nothing detects tampering. Use AES/GCM/NoPadding with a random 12-byte IV.",
        offset: m.index,
        match: m[0],
        fix: codemod("java.cipher-gcm"),
        asset: ASSET.aesEcbAnySize,
        data: { transformation: m[1] }
      });
    }
  }
  const hash2 = (offset, match, alg, hmac) => out.push(weakHashFinding({ prefix: "java", offset, match, alg, hmac, around: around(offset), codemodId: "java.hash-upgrade", passwordFix: "Use Argon2 or bcrypt (Spring Security's PasswordEncoder) and rehash on next login." }));
  for (const m of all(/\bMessageDigest\.getInstance\s*\(\s*"(MD5|MD2|SHA-?1|SHA)"/i, code2)) hash2(m.index, m[0], /md/i.test(m[1]) ? "md5" : "sha1", false);
  for (const m of all(/\bMac\.getInstance\s*\(\s*"Hmac(MD5|SHA1)"/i, code2)) hash2(m.index, m[0], m[1].toLowerCase() === "md5" ? "md5" : "sha1", true);
  for (const m of all(/\bDigestUtils\.(md5|sha1|sha)(Hex)?\s*\(/, code2)) hash2(m.index, m[0], m[1] === "md5" ? "md5" : "sha1", false);
  for (const m of all(/\bSSLContext\.getInstance\s*\(\s*"(SSL|SSLv2|SSLv3|TLSv1|TLSv1\.1)"/, code2)) {
    const v = m[1] === "SSL" ? "SSLv3" : m[1] === "TLSv1" ? "1.0" : m[1] === "TLSv1.1" ? "1.1" : m[1];
    out.push({
      ruleId: "java.tls-context-version",
      category: "tls",
      tier: "broken",
      severity: m[1] === "SSL" ? "medium" : "high",
      title: `SSLContext created for ${m[1]}`,
      detail: 'TLS 1.0, 1.1 and SSL are deprecated (RFC 8996). An SSLContext named for them also caps the versions it offers. Use SSLContext.getInstance("TLS"), which negotiates TLS 1.3 and 1.2 on current JDKs.',
      offset: m.index,
      match: m[0],
      fix: codemod("java.tls-context"),
      asset: ASSET.tls(v)
    });
  }
  for (const m of all(/\bsetEnabledProtocols\s*\(\s*new\s+String\s*\[\s*\]\s*\{/, code2)) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "java");
    if (close < 0) continue;
    const items = splitArgs(code2, open2, close, "java").map(([a, b]) => code2.slice(a, b).trim().replace(/^"|"$/g, ""));
    const weak = items.filter((i) => WEAK_PROTOCOLS.has(i));
    if (!weak.length) continue;
    out.push({ ruleId: "java.tls-protocols", category: "tls", tier: "broken", severity: "high", title: `TLS protocols include ${weak.join(", ")}`, detail: "TLS 1.0, 1.1 and SSL are deprecated (RFC 8996) and disallowed by NIST SP 800-52r2.", offset: m.index, match: m[0], fix: codemod("java.tls-protocols"), asset: ASSET.tls(weak[0] === "TLSv1" ? "1.0" : weak[0] === "TLSv1.1" ? "1.1" : weak[0]) });
  }
  for (const m of all(/\b(\w+)\s*=\s*KeyPairGenerator\.getInstance\s*\(\s*"(\w+)"/, code2)) {
    const alg = m[2].toUpperCase();
    let bits;
    if (alg === "RSA") {
      const init = new RegExp(`\\b${m[1]}\\.initialize\\s*\\(\\s*(\\d+)`).exec(code2.slice(m.index));
      if (init) {
        bits = Number(init[1]);
        const offset = m.index + init.index;
        if (bits < 2048) out.push({ ruleId: "java.rsa-small-key", category: "rsa-key-size", tier: "broken", severity: "high", title: `RSA key generated with ${bits} bits`, detail: "RSA keys under 2048 bits are below every current standard. New keys should be 3072 bits.", offset, match: init[0], fix: codemod("java.rsa-key-size"), asset: ASSET.rsa(bits), data: { bits } });
      }
    }
    const asset = alg === "RSA" ? ASSET.rsa(bits) : alg === "EC" ? ASSET.ecdsa : alg === "DSA" ? ASSET.dsa : alg === "DH" || alg === "DIFFIEHELLMAN" ? ASSET.dh : alg === "X25519" || alg === "XDH" ? ASSET.x25519 : alg.startsWith("ED") ? ASSET.eddsa : null;
    if (asset) out.push(inventory(m.index, m[0], asset, `${m[2]} key generation`));
  }
  for (const m of all(/\bnew\s+RSAKeyGenParameterSpec\s*\(\s*(\d+)/, code2)) {
    const bits = Number(m[1]);
    if (bits < 2048) out.push({ ruleId: "java.rsa-small-key", category: "rsa-key-size", tier: "broken", severity: "high", title: `RSA key generated with ${bits} bits`, detail: "RSA keys under 2048 bits are below every current standard. New keys should be 3072 bits.", offset: m.index, match: m[0], fix: codemod("java.rsa-key-size"), asset: ASSET.rsa(bits), data: { bits } });
  }
  for (const m of all(/\bSignature\.getInstance\s*\(\s*"(\w*?with(RSA|ECDSA|DSA)\w*|Ed25519|EdDSA|RSASSA-PSS)"/i, code2)) {
    const kind = (m[2] ?? m[1]).toUpperCase();
    out.push(inventory(m.index, m[0], kind === "RSA" || kind === "RSASSA-PSS" ? ASSET.rsa() : kind === "ECDSA" ? ASSET.ecdsa : kind === "DSA" ? ASSET.dsa : ASSET.eddsa, `${m[1]} signatures`));
  }
  for (const m of all(/\bKeyAgreement\.getInstance\s*\(\s*"(ECDH|DH|DiffieHellman|X25519|XDH)"/i, code2)) {
    out.push(inventory(m.index, m[0], /^ecdh$/i.test(m[1]) ? ASSET.ecdh : /x/i.test(m[1]) ? ASSET.x25519 : ASSET.dh, `${m[1]} key agreement`));
  }
  return out;
  function inventory(offset, match, asset, title) {
    return { ruleId: "java.asymmetric", category: "asymmetric", tier: "quantum", severity: "low", title, detail: ASYMMETRIC_DETAIL, offset, match, fix: none, asset };
  }
}
var WEAK_PROTOCOLS, LEGACY_CIPHER;
var init_java = __esm({
  "src/engine/rules/java.ts"() {
    "use strict";
    init_assets();
    init_source();
    init_hash();
    init_util();
    WEAK_PROTOCOLS = /* @__PURE__ */ new Set(["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]);
    LEGACY_CIPHER = { DES: ASSET.des, DESEDE: ASSET.tdes, TRIPLEDES: ASSET.tdes, RC4: ASSET.rc4, ARCFOUR: ASSET.rc4, BLOWFISH: ASSET.blowfish, RC2: ASSET.rc2 };
  }
});

// src/engine/rules/js.ts
function jwtBindings(code2) {
  const ns = /* @__PURE__ */ new Set();
  const verify2 = /* @__PURE__ */ new Set();
  const sign = /* @__PURE__ */ new Set();
  for (const m of all(/(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]jsonwebtoken['"]\s*\)/, code2)) ns.add(m[1]);
  for (const m of all(/import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+['"]jsonwebtoken['"]/, code2)) ns.add(m[1]);
  const named = [
    ...all(/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"]jsonwebtoken['"]\s*\)/, code2),
    ...all(/import\s*\{([^}]*)\}\s*from\s*['"]jsonwebtoken['"]/, code2)
  ];
  for (const m of named) {
    for (const part of m[1].split(",")) {
      const [orig, alias] = part.split(/\s*(?::|\bas\b)\s*/).map((s) => s.trim());
      const local = alias || orig;
      if (orig === "verify") verify2.add(local);
      if (orig === "sign") sign.add(local);
    }
  }
  return { ns: [...ns], verify: [...verify2], sign: [...sign] };
}
function resolveString(code2, content, expr) {
  const lit2 = expr.trim().match(/^(['"`])(.*)\1$/s);
  if (lit2) return { value: lit2[2], offset: -1 };
  const fallback = expr.match(/\|\|\s*(['"])(.*?)\1\s*$/) ?? expr.match(/\?\?\s*(['"])(.*?)\1\s*$/);
  if (fallback) return { value: fallback[2], offset: -1 };
  const id = expr.trim().match(/^[A-Za-z_$][\w$]*$/);
  if (!id) return null;
  const decl = new RegExp(`(?:const|let|var)\\s+${id[0].replace(/\$/g, "\\$")}\\s*=\\s*(?:process\\.env\\.\\w+\\s*(?:\\|\\||\\?\\?)\\s*)?(['"])(.*?)\\1`).exec(code2);
  return decl ? { value: decl[2], offset: decl.index } : null;
}
function jsRules({ file, code: code2, facts }) {
  const out = [];
  const src2 = file.content;
  const around = (off, b = 6, a = 6) => window(src2, lineOf(src2, off), b, a);
  const nodeMajor = nearest(facts.nodeMajorByDir, file.path);
  const browser = looksLikeBrowser(file.path, code2);
  const usesNodeCrypto = /require\(\s*['"](node:)?crypto['"]\s*\)|from\s+['"](node:)?crypto['"]/.test(code2);
  for (const m of all(/\bcreate(Hash|Hmac)\s*\(\s*(['"])(md5|sha1|sha-1|md4|ripemd160)\2/i, code2)) {
    const isHmac = m[1] === "Hmac";
    const alg = m[3].toLowerCase().replace("-", "");
    const use = hashUse(around(m.index));
    const base = { category: "weak-hash", offset: m.index, match: m[0], data: { alg, hmac: isHmac } };
    if (use === "non-security") {
      out.push({ ...base, ruleId: "js.weak-hash.non-security", tier: "exposed", severity: "info", title: `${alg.toUpperCase()} used for a non-security purpose`, detail: "Fine for checksums and cache keys. Listed in the CBOM so the inventory is complete.", fix: none, asset: alg === "md5" ? ASSET.md5 : ASSET.sha1 });
      continue;
    }
    if (isHmac) {
      out.push({
        ...base,
        ruleId: "js.weak-hmac",
        tier: "exposed",
        severity: "medium",
        title: `HMAC-${alg.toUpperCase()} signature`,
        detail: `HMAC with ${alg.toUpperCase()} is deprecated by NIST and fails most compliance reviews. HMAC-SHA256 is the drop-in replacement when this code both creates and checks the signature.`,
        fix: use === "integrity-external" ? issue("The signature format is defined by another service, so changing the algorithm here would break verification.") : codemod("js.hash-upgrade"),
        asset: alg === "md5" ? ASSET.hmacMd5 : ASSET.hmacSha1
      });
      continue;
    }
    out.push({
      ...base,
      ruleId: use === "password" ? "js.weak-hash.password" : "js.weak-hash",
      tier: "broken",
      severity: use === "password" ? "critical" : use === "security" ? "high" : "medium",
      title: use === "password" ? `Passwords hashed with ${alg.toUpperCase()}` : `${alg.toUpperCase()} used for security`,
      detail: use === "password" ? `${alg.toUpperCase()} is fast, so stolen password hashes can be cracked at billions of guesses per second. Passwords need a slow, salted KDF (scrypt, Argon2id or bcrypt) and a migration that rehashes on next login.` : `${alg.toUpperCase()} has practical collision attacks. Anything that relies on it to be unforgeable (tokens, signatures, integrity checks) can be attacked today.`,
      fix: use === "password" ? issue(PASSWORD_MIGRATION) : use === "security" ? codemod("js.hash-upgrade") : use === "integrity-external" ? issue("The digest format is defined by another service.") : issue("Could not tell what this hash protects. If the digest is stored or compared with stored values, changing it needs a migration."),
      asset: alg === "md5" ? ASSET.md5 : ASSET.sha1
    });
  }
  for (const m of all(/(['"])((?:aes|aria|camellia)-(128|192|256)-ecb|des-ecb|des(?:-ede3?)?(?:-cbc|-cfb|-ofb)?|des3|rc4(?:-\d+)?|bf(?:-cbc|-ecb|-cfb|-ofb)?|blowfish)\1/i, code2)) {
    if (!/createCipher|createDecipher/.test(code2)) continue;
    const name = m[2].toLowerCase();
    const ecb = name.endsWith("-ecb") && !name.startsWith("des") && !name.startsWith("bf");
    const asset = ecb ? ASSET.aesEcb(Number(m[3])) : name.startsWith("rc4") ? ASSET.rc4 : name.startsWith("bf") || name === "blowfish" ? ASSET.blowfish : name.includes("ede") || name === "des3" ? ASSET.tdes : ASSET.des;
    out.push({
      ruleId: ecb ? "js.aes-ecb" : "js.legacy-cipher",
      category: "weak-cipher",
      tier: "broken",
      severity: "high",
      title: ecb ? "AES in ECB mode" : `${asset.name} encryption`,
      detail: ecb ? "ECB encrypts identical blocks to identical ciphertext, so patterns in the data leak, and nothing detects tampering. AES-256-GCM with a random IV fixes both." : `${asset.name} is a retired cipher with practical attacks. AES-256-GCM is the replacement.`,
      offset: m.index,
      match: m[0],
      fix: browser ? issue("Browser code: node:crypto is not available.") : codemod("js.cipher-gcm"),
      asset,
      data: { cipher: name }
    });
  }
  for (const m of all(/\bcreate(Cipher|Decipher)\s*\(/, code2)) {
    out.push({
      ruleId: "js.create-cipher",
      category: "weak-cipher",
      tier: "broken",
      severity: "high",
      title: m[1] === "Decipher" ? "crypto.createDecipher without an IV" : "crypto.createCipher without an IV",
      detail: "createCipher derives the key from a password with one round of MD5 and uses no random IV, so equal plaintexts give equal ciphertexts. It was removed in Node 22. createCipheriv with AES-256-GCM, a random IV and an authentication tag replaces it.",
      offset: m.index,
      match: m[0],
      fix: codemod("js.cipher-gcm"),
      asset: ASSET.aesUnknownIv
    });
  }
  for (const m of all(/\bMath\.random\s*\(\s*\)/, code2)) {
    const ctx = around(m.index, 4, 2);
    if (!isTokenContext(ctx)) continue;
    const rest = code2.slice(m.index);
    const before = code2.slice(Math.max(0, m.index - 16), m.index);
    const toString36 = /^Math\.random\(\)\.toString\(\s*36\s*\)(?:\.(?:substring|substr|slice)\(\s*2\s*(?:,\s*\d+\s*)?\))?/.test(rest);
    const floorMul = /Math\.floor\(\s*$/.test(before) && /^Math\.random\(\)\s*\*/.test(rest);
    const fixable = !browser && (toString36 || floorMul);
    out.push({
      ruleId: "js.math-random-secret",
      category: "randomness",
      tier: "exposed",
      severity: "high",
      title: "Math.random used for a token or secret",
      detail: "Math.random is not a cryptographic generator. Its output can be predicted from a few observed values, so tokens built from it can be guessed. crypto.randomBytes and crypto.randomInt draw from the operating system's secure generator.",
      offset: m.index,
      match: m[0],
      fix: fixable ? codemod("js.secure-random") : issue(browser ? "Browser code: use crypto.getRandomValues or crypto.randomUUID." : "The expression shape is not one the codemod rewrites safely."),
      asset: ASSET.prng,
      data: { form: toString36 ? "toString36" : floorMul ? "floorMul" : "other" }
    });
  }
  for (const m of all(/\bminVersion\s*:\s*(['"])(TLSv1(?:\.1)?|SSLv3)\1/, code2)) {
    out.push({
      ruleId: "js.tls-min-version",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: `TLS minimum version set to ${m[2]}`,
      detail: "TLS 1.0 and 1.1 were formally deprecated in 2021 (RFC 8996) and are disallowed by NIST SP 800-52r2 and PCI DSS. Set the minimum to TLS 1.2.",
      offset: m.index,
      match: m[0],
      fix: codemod("js.tls-min-version"),
      asset: ASSET.tls(m[2].replace("TLSv", "")),
      data: { value: m[2] }
    });
  }
  for (const m of all(/\bsecureProtocol\s*:\s*(['"])(SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:server_|client_)?method\1/, code2)) {
    out.push({
      ruleId: "js.tls-secure-protocol",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: `TLS pinned to ${m[2]} with secureProtocol`,
      detail: "secureProtocol pins one legacy protocol version. Replace it with minVersion: 'TLSv1.2' so TLS 1.2 and 1.3 are negotiated.",
      offset: m.index,
      match: m[0],
      fix: codemod("js.tls-min-version"),
      asset: ASSET.tls(m[2].replace("TLSv", "").replace("_", "."))
    });
  }
  for (const m of all(/\brejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/, code2)) {
    out.push({
      ruleId: "js.tls-no-verify",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: "TLS certificate verification disabled",
      detail: "With verification off, anyone on the network path can impersonate the server. Trust the right CA instead (the `ca` option) rather than disabling checks.",
      offset: m.index,
      match: m[0],
      fix: issue("Turning verification back on can break connections to internal services with private CAs; the right CA bundle has to be supplied."),
      asset: ASSET.certKey
    });
  }
  for (const m of all(/\bciphers\s*:\s*(['"])([^'"]+)\1/, code2)) {
    const weak = weakCipherList(m[2]);
    if (!weak.length) continue;
    out.push({
      ruleId: "js.tls-weak-ciphers",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: "Weak TLS cipher suites enabled",
      detail: `The cipher list enables ${weak.join(", ")}. These have practical attacks. The Mozilla intermediate list keeps compatibility with every client from the last decade.`,
      offset: m.index,
      match: m[0],
      fix: codemod("js.tls-ciphers"),
      asset: ASSET.tlsCiphers,
      data: { replacement: MOZILLA_INTERMEDIATE }
    });
  }
  for (const m of all(/\becdhCurve\s*:\s*(['"])([^'"]+)\1/, code2)) {
    const curves = m[2];
    if (curves === "auto" || curves.toUpperCase().includes("MLKEM")) continue;
    out.push({
      ruleId: "js.tls-no-hybrid-pq",
      category: "pq-kex",
      tier: "quantum",
      severity: "medium",
      title: "TLS key exchange excludes X25519MLKEM768",
      detail: `ecdhCurve is pinned to "${curves}", which rules out the hybrid post-quantum group. Traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later").`,
      offset: m.index,
      match: m[0],
      fix: codemod("js.tls-hybrid-pq"),
      asset: ASSET.tlsGroups,
      data: { curves, nodeMajor: nodeMajor ?? 0 }
    });
  }
  for (const m of all(/\b(?:tls|https|http2)\.(?:createServer|createSecureServer)\s*\(/, code2)) {
    if (/\becdhCurve\s*:/.test(code2)) continue;
    if (nodeMajor != null && nodeMajor >= 24) continue;
    out.push({
      ruleId: "js.runtime-no-pq",
      category: "pq-kex",
      tier: "quantum",
      severity: nodeMajor == null ? "info" : "medium",
      title: nodeMajor == null ? "Node version not pinned for post-quantum TLS" : `Node ${nodeMajor} cannot negotiate X25519MLKEM768`,
      detail: nodeMajor == null ? "This TLS server uses OpenSSL's default groups. Node 24 and later ship OpenSSL 3.5+, which offers X25519MLKEM768 by default. Pin `engines.node` to 24 or later to guarantee it." : `Node ${nodeMajor} ships an OpenSSL without ML-KEM. Upgrading to Node 24 or later turns on hybrid post-quantum key exchange with no code change.`,
      offset: m.index,
      match: m[0],
      fix: issue("Runtime upgrade, not a code change."),
      asset: ASSET.tlsGroups
    });
  }
  for (const m of all(/\bgenerateKeyPair(?:Sync)?\s*\(\s*(['"])(rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)\1/, code2)) {
    const kind = m[2];
    const open2 = code2.indexOf("(", m.index);
    const close = matchBracket(code2, open2, "js");
    const call = close > 0 ? code2.slice(open2, close) : "";
    const bits = Number(call.match(/modulusLength\s*:\s*(\d+)/)?.[1] ?? 0);
    if (kind.startsWith("rsa") && bits && bits < 2048) {
      out.push({
        ruleId: "js.rsa-small-key",
        category: "rsa-key-size",
        tier: "broken",
        severity: "high",
        title: `RSA key generated with ${bits} bits`,
        detail: `RSA keys under 2048 bits are below every current standard; ${bits}-bit keys are within reach of well-funded attackers. New keys should be 3072 bits (NIST's 128-bit security level).`,
        offset: m.index,
        match: m[0] + bits,
        fix: codemod("js.rsa-key-size"),
        asset: ASSET.rsa(bits),
        data: { bits }
      });
    }
    const asset = kind.startsWith("rsa") ? ASSET.rsa(bits || void 0) : kind === "ec" ? ASSET.ecdsa : kind === "dsa" ? ASSET.dsa : kind === "dh" ? ASSET.dh : kind.startsWith("ed") ? ASSET.eddsa : ASSET.x25519;
    out.push(inventory("js.asymmetric-keygen", m.index, m[0], asset, `${asset.name} key generation`));
  }
  const inv = [
    [/\bcreateSign\s*\(/, { ...ASSET.rsa(), name: "RSA/ECDSA signature" }, "Digital signature (createSign)"],
    [/\bcreateECDH\s*\(/, ASSET.ecdh, "ECDH key agreement"],
    [/\b(?:publicEncrypt|privateDecrypt)\s*\(/, ASSET.rsa(), "RSA encryption"],
    [/\bcreateDiffieHellman(?:Group)?\s*\(/, ASSET.dh, "Diffie-Hellman key agreement"],
    [/\bnew\s+NodeRSA\b/, ASSET.rsa(), "RSA via node-rsa"]
  ];
  for (const [re, asset, title] of inv) for (const m of all(re, code2)) out.push(inventory("js.asymmetric", m.index, m[0], asset, title));
  for (const m of all(/\balgorithm\s*:\s*(['"])((?:RS|ES|PS)\d{3}|EdDSA)\1/, code2)) out.push(inventory("js.jwt-asymmetric", m.index, m[0], ASSET.jwtAsym(m[2]), `JWT signed with ${m[2]}`));
  for (const m of all(/\balgorithms?\s*:\s*(?:\[[^\]]*(['"])none\1[^\]]*\]|(['"])none\2)/i, code2)) {
    out.push({
      ruleId: "js.jwt-alg-none",
      category: "jwt",
      tier: "broken",
      severity: "critical",
      title: "JWT accepts alg none",
      detail: "Allowing the none algorithm lets anyone forge a token by removing the signature. Remove it from the accepted list.",
      offset: m.index,
      match: m[0],
      fix: codemod("js.jwt-pin"),
      asset: ASSET.jwtNone
    });
  }
  const jwt = jwtBindings(code2);
  const calls = [...jwt.ns.map((n) => `${n}\\.verify`), ...jwt.verify].map((s) => s.replace(/\$/g, "\\$"));
  if (calls.length) {
    for (const m of all(new RegExp(`(?:^|[^\\w$.])(${calls.join("|")})\\s*\\(`), code2)) {
      const open2 = m.index + m[0].length - 1;
      const close = matchBracket(code2, open2, "js");
      if (close < 0) continue;
      const args = splitArgs(code2, open2, close, "js");
      if (args.length < 2) continue;
      const third = args[2] ? code2.slice(args[2][0], args[2][1]).trim() : "";
      let mode = null;
      if (!third) mode = "append";
      else if (third.startsWith("{")) mode = /\balgorithms\s*:/.test(third) ? null : "object";
      else if (/^(async\s+)?function\b|^\(?[\w\s,]*\)?\s*=>/.test(third) || /^(cb|callback|done|next)$/.test(third)) mode = "before-callback";
      if (!mode) continue;
      const secretExpr = code2.slice(args[1][0], args[1][1]);
      const asymmetricKey = /public|pem|cert|jwks|getKey|key_?set/i.test(secretExpr);
      const alg = singleJwtAlg(facts, "js") ?? (facts.jwtAlgs.js.length === 0 && !asymmetricKey ? "HS256" : null);
      const at = m.index + m[0].indexOf(m[1]);
      out.push({
        ruleId: "js.jwt-unpinned",
        category: "jwt",
        tier: "exposed",
        severity: "high",
        title: "JWT verified without pinning the algorithm",
        detail: "jwt.verify without an `algorithms` list trusts the algorithm named in the token header. That is the root of algorithm-confusion attacks (a public key reused as an HMAC secret). Pin the one algorithm the app signs with.",
        offset: at,
        match: code2.slice(at, close + 1).replace(/\s+/g, " ").slice(0, 120),
        fix: alg ? codemod("js.jwt-pin") : issue("Could not tell which single algorithm the app signs with."),
        asset: alg ? ASSET.jwtHmac(alg) : void 0,
        data: { mode, alg: alg ?? "", open: open2, close, thirdStart: args[2]?.[0] ?? -1 }
      });
    }
  }
  const signCalls = [...jwt.ns.map((n) => `${n}\\.(?:sign|verify)`), ...jwt.sign, ...jwt.verify].map((s) => s.replace(/\$/g, "\\$"));
  if (signCalls.length) {
    const reported = /* @__PURE__ */ new Set();
    for (const m of all(new RegExp(`(?:^|[^\\w$.])(?:${signCalls.join("|")})\\s*\\(`), code2)) {
      const open2 = m.index + m[0].length - 1;
      const close = matchBracket(code2, open2, "js");
      if (close < 0) continue;
      const args = splitArgs(code2, open2, close, "js");
      if (args.length < 2) continue;
      const secret = resolveString(code2, src2, code2.slice(args[1][0], args[1][1]));
      if (!secret || secret.value.length >= 32 || /BEGIN [A-Z ]*KEY/.test(secret.value)) continue;
      const at = secret.offset >= 0 ? secret.offset : args[1][0];
      if (reported.has(at)) continue;
      reported.add(at);
      out.push({
        ruleId: "js.jwt-weak-secret",
        category: "jwt",
        tier: "exposed",
        severity: "high",
        title: "JWT HMAC secret is short and hardcoded",
        detail: `The HMAC secret is ${secret.value.length} characters and lives in source code. Short secrets can be brute-forced offline from any captured token, and a secret in git is shared with everyone who can read the repo. Use 32+ random bytes from a secret store.`,
        offset: at,
        match: `jwt-secret:${at}`,
        fix: issue("The secret has to be rotated and moved to a secret store; that cannot be done in a pull request."),
        asset: ASSET.jwtHmac(),
        data: { maskAll: true }
      });
    }
  }
  return out;
  function inventory(ruleId, offset, match, asset, title) {
    return {
      ruleId,
      category: "asymmetric",
      tier: "quantum",
      severity: "low",
      title,
      detail: "RSA and elliptic-curve cryptography will be broken by a large quantum computer. Inventory item: there is no drop-in replacement in Node yet, so plan the move to ML-KEM and ML-DSA, starting with whatever protects long-lived data.",
      offset,
      match,
      fix: none,
      asset
    };
  }
}
var init_js = __esm({
  "src/engine/rules/js.ts"() {
    "use strict";
    init_assets();
    init_context();
    init_facts();
    init_source();
    init_util();
  }
});

// src/engine/rules/python.ts
function pythonRules({ file, code: code2, facts }) {
  const out = [];
  const src2 = file.content;
  const around = (off, b = 6, a = 6) => window(src2, lineOf(src2, off), b, a);
  for (const m of all(/\bhashlib\.(md5|sha1)\b|\bhashlib\.new\s*\(\s*(['"])(md5|sha1)\2|digestmod\s*=\s*(['"])(md5|sha1)\4/, code2)) {
    const alg = (m[1] ?? m[3] ?? m[5]).toLowerCase();
    const line = src2.split("\n")[lineOf(src2, m.index) - 1] ?? "";
    if (/usedforsecurity\s*=\s*False/.test(line)) continue;
    const isHmac = /\bhmac\.(new|digest)\s*\(|digestmod/.test(line);
    const use = hashUse(around(m.index));
    const asset = isHmac ? alg === "md5" ? ASSET.hmacMd5 : ASSET.hmacSha1 : alg === "md5" ? ASSET.md5 : ASSET.sha1;
    const base = { category: "weak-hash", offset: m.index, match: m[0], asset, data: { alg, hmac: isHmac } };
    if (use === "non-security") {
      out.push({ ...base, ruleId: "py.weak-hash.non-security", tier: "exposed", severity: "info", title: `${alg.toUpperCase()} used for a non-security purpose`, detail: "Fine for checksums and cache keys. Pass usedforsecurity=False to make the intent explicit.", fix: none });
      continue;
    }
    if (isHmac) {
      out.push({
        ...base,
        ruleId: "py.weak-hmac",
        tier: "exposed",
        severity: "medium",
        title: `HMAC-${alg.toUpperCase()} signature`,
        detail: `HMAC with ${alg.toUpperCase()} is deprecated by NIST and fails most compliance reviews. HMAC-SHA256 is the drop-in replacement when this code both creates and checks the signature.`,
        fix: use === "integrity-external" ? issue("The signature format is defined by another service.") : codemod("py.hash-upgrade")
      });
      continue;
    }
    out.push({
      ...base,
      ruleId: use === "password" ? "py.weak-hash.password" : "py.weak-hash",
      tier: "broken",
      severity: use === "password" ? "critical" : use === "security" ? "high" : "medium",
      title: use === "password" ? `Passwords hashed with ${alg.toUpperCase()}` : `${alg.toUpperCase()} used for security`,
      detail: use === "password" ? `${alg.toUpperCase()} is fast, so stolen password hashes can be cracked at billions of guesses per second. Use hashlib.scrypt or argon2-cffi with a per-user salt, and rehash on next login.` : `${alg.toUpperCase()} has practical collision attacks. Anything that relies on it to be unforgeable can be attacked today.`,
      fix: use === "password" ? issue(PASSWORD_MIGRATION) : use === "security" ? codemod("py.hash-upgrade") : issue("Could not tell what this hash protects. If the digest is stored, changing it needs a migration.")
    });
  }
  if (/^\s*(import\s+random\b|from\s+random\s+import)/m.test(code2)) {
    for (const m of all(/(?<![\w.])random\.(choice|choices|randint|randrange|random|getrandbits|sample|uniform|shuffle)\s*\(/, code2)) {
      if (!isTokenContext(around(m.index, 4, 2))) continue;
      const fn = m[1];
      const open2 = m.index + m[0].length - 1;
      const close = matchBracket(code2, open2, "python");
      const args = close > 0 ? splitArgs(code2, open2, close, "python").map(([a, b]) => code2.slice(a, b).trim()) : [];
      const fixable = fn === "choice" || fn === "getrandbits" || fn === "randint" && args.length === 2 && args.every((a) => /^\d+$/.test(a)) || fn === "randrange" && args.length === 1 || fn === "choices" && args.length === 2 && /^k\s*=/.test(args[1]);
      out.push({
        ruleId: "py.random-secret",
        category: "randomness",
        tier: "exposed",
        severity: "high",
        title: `random.${fn} used for a token or secret`,
        detail: "The random module is a Mersenne Twister: 624 observed outputs reveal its state and every future value. The secrets module uses the operating system's secure generator.",
        offset: m.index,
        match: m[0],
        fix: fixable ? codemod("py.secure-random") : issue("No exact secrets-module equivalent for this call; it needs a manual rewrite."),
        asset: ASSET.prng,
        data: { fn }
      });
    }
  }
  for (const m of all(/\bssl\.PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b/, code2)) {
    out.push({
      ruleId: "py.tls-legacy-protocol",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: `TLS context pinned to ${m[1].replace("_", ".")}`,
      detail: "The context only speaks a deprecated protocol version (RFC 8996). Use PROTOCOL_TLS_SERVER or PROTOCOL_TLS_CLIENT with minimum_version = TLSv1_2.",
      offset: m.index,
      match: m[0],
      fix: /load_cert_chain|server_side\s*=\s*True/.test(code2) ? codemod("py.tls-min-version") : issue("Client contexts also turn on hostname checking when upgraded, which needs a human to confirm."),
      asset: ASSET.tls(m[1].replace("TLSv", "").replace("_", ".")),
      data: { proto: m[1] }
    });
  }
  for (const m of all(/\bminimum_version\s*=\s*ssl\.TLSVersion\.(SSLv3|TLSv1|TLSv1_1|MINIMUM_SUPPORTED)\b/, code2)) {
    out.push({
      ruleId: "py.tls-min-version",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: `TLS minimum version set to ${m[1]}`,
      detail: "TLS 1.0 and 1.1 are deprecated (RFC 8996) and disallowed by NIST SP 800-52r2. Set the minimum to TLSv1_2.",
      offset: m.index,
      match: m[0],
      fix: codemod("py.tls-min-version"),
      asset: ASSET.tls(m[1])
    });
  }
  for (const m of all(/\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bcheck_hostname\s*=\s*False\b|\bssl\.CERT_NONE\b/, code2)) {
    out.push({
      ruleId: "py.tls-no-verify",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: "TLS certificate verification disabled",
      detail: "Without verification anyone on the network path can impersonate the server. Point verify/cafile at the right CA instead.",
      offset: m.index,
      match: m[0],
      fix: issue("Re-enabling verification needs the right CA bundle for this service."),
      asset: ASSET.certKey
    });
  }
  for (const m of all(/\.set_ciphers\s*\(\s*(['"])([^'"]+)\1/, code2)) {
    const weak = weakCipherList(m[2]);
    if (!weak.length) continue;
    out.push({
      ruleId: "py.tls-weak-ciphers",
      category: "tls",
      tier: "broken",
      severity: "high",
      title: "Weak TLS cipher suites enabled",
      detail: `set_ciphers enables ${weak.join(", ")}, which have practical attacks.`,
      offset: m.index,
      match: m[0],
      fix: codemod("py.tls-ciphers"),
      asset: ASSET.tlsCiphers
    });
  }
  for (const m of all(/^[ \t]*\w+(?:\.\w+)*\.set_ecdh_curve\s*\(\s*(['"])([^'"]+)\1\s*\)[ \t]*$/m, code2)) {
    if (m[2].toUpperCase().includes("MLKEM")) continue;
    out.push({
      ruleId: "py.tls-no-hybrid-pq",
      category: "pq-kex",
      tier: "quantum",
      severity: "medium",
      title: `TLS key exchange pinned to ${m[2]}`,
      detail: "set_ecdh_curve pins one classical curve and rules out X25519MLKEM768. Removing the call lets OpenSSL pick its default groups, which include the hybrid post-quantum group on OpenSSL 3.5 and later and stay classical (but safe) on older builds.",
      offset: m.index,
      match: m[0].trim(),
      fix: codemod("py.tls-hybrid-pq"),
      asset: ASSET.tlsGroups
    });
  }
  for (const m of all(/\bssl\.wrap_socket\s*\(/, code2)) {
    out.push({ ruleId: "py.ssl-wrap-socket", category: "tls", tier: "exposed", severity: "medium", title: "ssl.wrap_socket (removed in Python 3.12)", detail: "wrap_socket skips hostname checks and was removed in Python 3.12. Use SSLContext.wrap_socket.", offset: m.index, match: m[0], fix: issue("Needs an SSLContext chosen for client or server use.") });
  }
  for (const m of all(/\b(DES|DES3|ARC4|ARC2|Blowfish|CAST)\.new\s*\(|\balgorithms\.(TripleDES|ARC4|Blowfish|IDEA|CAST5|SEED)\b/, code2)) {
    const name = m[1] ?? m[2];
    const asset = /ARC4/.test(name) ? ASSET.rc4 : /DES3|TripleDES/.test(name) ? ASSET.tdes : /Blowfish/.test(name) ? ASSET.blowfish : ASSET.des;
    out.push({ ruleId: "py.legacy-cipher", category: "weak-cipher", tier: "broken", severity: "high", title: `${name} encryption`, detail: `${name} is a retired cipher with practical attacks. Use AES-256-GCM (cryptography's AESGCM).`, offset: m.index, match: m[0], fix: issue("Changing the cipher changes the ciphertext format; stored data needs a migration plan."), asset });
  }
  for (const m of all(/\bAES\.MODE_ECB\b|\bmodes\.ECB\s*\(/, code2)) {
    out.push({ ruleId: "py.aes-ecb", category: "weak-cipher", tier: "broken", severity: "high", title: "AES in ECB mode", detail: "ECB leaks patterns in the plaintext and detects no tampering. Use AESGCM with a random 12-byte nonce.", offset: m.index, match: m[0], fix: issue("Changing the mode changes the ciphertext format; stored data needs a migration plan."), asset: ASSET.aesEcb(256) });
  }
  for (const m of all(/\brsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(|\brsa\.newkeys\s*\(/, code2)) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "python");
    const call = close > 0 ? code2.slice(open2, close + 1) : "";
    const bits = Number(call.match(/key_size\s*=\s*(\d+)/)?.[1] ?? call.match(/^\(\s*(\d+)/)?.[1] ?? 0);
    if (bits && bits < 2048) {
      out.push({ ruleId: "py.rsa-small-key", category: "rsa-key-size", tier: "broken", severity: "high", title: `RSA key generated with ${bits} bits`, detail: `RSA keys under 2048 bits are below every current standard. New keys should be 3072 bits.`, offset: m.index, match: m[0] + bits, fix: codemod("py.rsa-key-size"), asset: ASSET.rsa(bits), data: { bits } });
    }
    out.push(inventory("py.asymmetric-keygen", m.index, m[0], ASSET.rsa(bits || void 0), "RSA key generation"));
  }
  const inv = [
    [/\bec\.generate_private_key\s*\(/, ASSET.ecdsa, "Elliptic-curve key generation"],
    [/\bec\.ECDH\s*\(|\bX25519PrivateKey\.generate\s*\(/, ASSET.ecdh, "ECDH key agreement"],
    [/\bpadding\.(?:PKCS1v15|OAEP|PSS)\s*\(/, ASSET.rsa(), "RSA encryption or signature"],
    [/\bEd25519PrivateKey\.generate\s*\(/, ASSET.eddsa, "Ed25519 signing key"],
    [/\bdsa\.generate_private_key\s*\(/, ASSET.dsa, "DSA key generation"]
  ];
  for (const [re, asset, title] of inv) for (const m of all(re, code2)) out.push(inventory("py.asymmetric", m.index, m[0], asset, title));
  if (/^\s*import\s+jwt\b|^\s*from\s+jwt\s+import/m.test(code2)) {
    for (const m of all(/\bjwt\.decode\s*\(/, code2)) {
      const open2 = m.index + m[0].length - 1;
      const close = matchBracket(code2, open2, "python");
      if (close < 0) continue;
      const call = code2.slice(open2, close + 1);
      if (/verify_signature['"]\s*:\s*False|\bverify\s*=\s*False/.test(call)) {
        out.push({ ruleId: "py.jwt-no-verify", category: "jwt", tier: "broken", severity: "critical", title: "JWT decoded without verifying the signature", detail: "With signature verification off, any token is accepted. Anyone can log in as anyone.", offset: m.index, match: m[0], fix: issue("Turning verification on needs the right key; if this is intentional (reading claims before verifying), move it out of the auth path."), asset: ASSET.jwtNone });
        continue;
      }
      const algs = call.match(/algorithms\s*=\s*\[([^\]]*)\]/);
      if (algs && /['"]none['"]/i.test(algs[1])) {
        out.push({ ruleId: "py.jwt-alg-none", category: "jwt", tier: "broken", severity: "critical", title: "JWT accepts alg none", detail: "Allowing none lets anyone forge a token by removing the signature.", offset: m.index, match: m[0], fix: codemod("py.jwt-pin"), asset: ASSET.jwtNone });
        continue;
      }
      if (!algs && !/algorithms\s*=/.test(call)) {
        const alg = singleJwtAlg(facts, "python") ?? (facts.jwtAlgs.python.length === 0 ? "HS256" : null);
        out.push({ ruleId: "py.jwt-unpinned", category: "jwt", tier: "exposed", severity: "high", title: "JWT decoded without an algorithms list", detail: "PyJWT 2 refuses to decode without `algorithms`, and PyJWT 1 trusts the token header. Pin the algorithm the app signs with.", offset: m.index, match: m[0], fix: alg ? codemod("py.jwt-pin") : issue("Could not tell which single algorithm the app signs with."), asset: alg ? ASSET.jwtHmac(alg) : void 0, data: { alg: alg ?? "" } });
      }
    }
    for (const m of all(/\bjwt\.encode\s*\(/, code2)) {
      const open2 = m.index + m[0].length - 1;
      const close = matchBracket(code2, open2, "python");
      if (close < 0) continue;
      const args = splitArgs(code2, open2, close, "python");
      if (args.length < 2) continue;
      const expr = code2.slice(args[1][0], args[1][1]).trim();
      const lit2 = expr.match(/^(['"])(.*)\1$/);
      const id = expr.match(/^[A-Za-z_]\w*$/);
      const decl = id ? new RegExp(`^\\s*${id[0]}\\s*=\\s*(?:os\\.environ\\.get\\([^,]+,\\s*)?(['"])(.*?)\\1`, "m").exec(code2) : null;
      const value = lit2?.[2] ?? decl?.[2];
      if (value == null || value.length >= 32) continue;
      const at = decl ? decl.index : args[1][0];
      out.push({ ruleId: "py.jwt-weak-secret", category: "jwt", tier: "exposed", severity: "high", title: "JWT HMAC secret is short and hardcoded", detail: `The secret is ${value.length} characters and lives in source code. Use 32+ random bytes from a secret store.`, offset: at, match: `jwt-secret:${at}`, fix: issue("The secret has to be rotated and moved to a secret store."), asset: ASSET.jwtHmac(), data: { maskAll: true } });
    }
  }
  return out;
  function inventory(ruleId, offset, match, asset, title) {
    return { ruleId, category: "asymmetric", tier: "quantum", severity: "low", title, detail: "RSA and elliptic-curve cryptography will be broken by a large quantum computer. Inventory item: plan the move to ML-KEM and ML-DSA, starting with whatever protects long-lived data.", offset, match, fix: none, asset };
  }
}
var init_python = __esm({
  "src/engine/rules/python.ts"() {
    "use strict";
    init_assets();
    init_context();
    init_facts();
    init_source();
    init_util();
  }
});

// node_modules/@babel/parser/lib/index.js
function createPositionWithColumnOffset(position, columnOffset) {
  const {
    line,
    column,
    index
  } = position;
  return new Position(line, column + columnOffset, index + columnOffset);
}
function defineHidden(obj, key, value) {
  Object.defineProperty(obj, key, {
    enumerable: false,
    configurable: true,
    value
  });
}
function toParseErrorConstructor({
  toMessage,
  code: code2,
  reasonCode,
  syntaxPlugin
}) {
  const hasMissingPlugin = reasonCode === "MissingPlugin" || reasonCode === "MissingOneOfPlugins";
  return function constructor(loc, pos, details) {
    const error = new SyntaxError();
    error.code = code2;
    error.reasonCode = reasonCode;
    error.loc = loc;
    error.pos = pos;
    error.syntaxPlugin = syntaxPlugin;
    if (hasMissingPlugin) {
      error.missingPlugin = details.missingPlugin;
    }
    defineHidden(error, "clone", function clone(overrides = {}) {
      const {
        line,
        column,
        index = pos
      } = overrides.loc ?? loc;
      return constructor(new Position(line, column), index, {
        ...details,
        ...overrides.details
      });
    });
    defineHidden(error, "details", details);
    Object.defineProperty(error, "message", {
      configurable: true,
      get() {
        const message = `${toMessage(details)} (${loc.line}:${loc.column})`;
        this.message = message;
        return message;
      },
      set(value) {
        Object.defineProperty(this, "message", {
          value,
          writable: true
        });
      }
    });
    return error;
  };
}
function ParseErrorEnum(argument, syntaxPlugin) {
  if (Array.isArray(argument)) {
    return (parseErrorTemplates) => ParseErrorEnum(parseErrorTemplates, argument[0]);
  }
  const ParseErrorConstructors = {};
  for (const reasonCode of Object.keys(argument)) {
    const template = argument[reasonCode];
    const {
      message,
      ...rest
    } = typeof template === "string" ? {
      message: () => template
    } : typeof template === "function" ? {
      message: template
    } : template;
    const toMessage = typeof message === "string" ? () => message : message;
    ParseErrorConstructors[reasonCode] = toParseErrorConstructor({
      code: "BABEL_PARSER_SYNTAX_ERROR",
      reasonCode,
      toMessage,
      ...syntaxPlugin ? {
        syntaxPlugin
      } : {},
      ...rest
    });
  }
  return ParseErrorConstructors;
}
function createDefaultOptions() {
  return {
    sourceType: "script",
    sourceFilename: void 0,
    startIndex: 0,
    startColumn: 0,
    startLine: 1,
    allowAwaitOutsideFunction: false,
    allowReturnOutsideFunction: false,
    allowNewTargetOutsideFunction: false,
    allowImportExportEverywhere: false,
    allowSuperOutsideMethod: false,
    allowUndeclaredExports: false,
    allowYieldOutsideFunction: false,
    plugins: [],
    strictMode: void 0,
    ranges: false,
    locations: true,
    tokens: false,
    createImportExpressions: true,
    createParenthesizedExpressions: false,
    errorRecovery: false,
    attachComment: true,
    annexB: true
  };
}
function getOptions(opts) {
  const options = createDefaultOptions();
  if (opts == null) {
    return options;
  }
  if (opts.annexB != null && opts.annexB !== false) {
    throw new Error("The `annexB` option can only be set to `false`.");
  }
  for (const key of Object.keys(options)) {
    if (opts[key] != null) options[key] = opts[key];
  }
  if (options.startLine === 1) {
    if (opts.startIndex == null && options.startColumn > 0) {
      options.startIndex = options.startColumn;
    } else if (opts.startColumn == null && options.startIndex > 0) {
      options.startColumn = options.startIndex;
    }
  } else if (opts.startColumn == null || opts.startIndex == null) {
    throw new Error("With a `startLine > 1` you must also specify `startIndex` and `startColumn`.");
  }
  if (options.sourceType === "commonjs") {
    if (opts.allowAwaitOutsideFunction != null) {
      throw new Error("The `allowAwaitOutsideFunction` option cannot be used with `sourceType: 'commonjs'`.");
    }
    if (opts.allowReturnOutsideFunction != null) {
      throw new Error("`sourceType: 'commonjs'` implies `allowReturnOutsideFunction: true`, please remove the `allowReturnOutsideFunction` option or use `sourceType: 'script'`.");
    }
    if (opts.allowNewTargetOutsideFunction != null) {
      throw new Error("`sourceType: 'commonjs'` implies `allowNewTargetOutsideFunction: true`, please remove the `allowNewTargetOutsideFunction` option or use `sourceType: 'script'`.");
    }
  }
  return options;
}
function createKeyword(name, options = {}) {
  options.keyword = name;
  const token = createToken(name, options);
  keywords$1.set(name, token);
  return token;
}
function createBinop(name, binop) {
  return createToken(name, {
    beforeExpr,
    binop
  });
}
function createToken(name, options = {}) {
  ++tokenTypeCounter;
  tokenLabels.push(name);
  tokenBinops.push(options.binop ?? -1);
  tokenBeforeExprs.push(options.beforeExpr ?? false);
  tokenStartsExprs.push(options.startsExpr ?? false);
  tokenPrefixes.push(options.prefix ?? false);
  tokenTypes.push(new ExportedTokenType(name, options));
  return tokenTypeCounter;
}
function createKeywordLike(name, options = {}) {
  ++tokenTypeCounter;
  keywords$1.set(name, tokenTypeCounter);
  tokenLabels.push(name);
  tokenBinops.push(options.binop ?? -1);
  tokenBeforeExprs.push(options.beforeExpr ?? false);
  tokenStartsExprs.push(options.startsExpr ?? false);
  tokenPrefixes.push(options.prefix ?? false);
  tokenTypes.push(new ExportedTokenType("name", options));
  return tokenTypeCounter;
}
function tokenIsIdentifier(token) {
  return token >= 89 && token <= 132;
}
function tokenKeywordOrIdentifierIsKeyword(token) {
  return token <= 88;
}
function tokenIsKeywordOrIdentifier(token) {
  return token >= 54 && token <= 132;
}
function tokenIsLiteralPropertyName(token) {
  return token >= 54 && token <= 135;
}
function tokenComesBeforeExpression(token) {
  return tokenBeforeExprs[token];
}
function tokenCanStartExpression(token) {
  return tokenStartsExprs[token];
}
function tokenIsAssignment(token) {
  return token >= 25 && token <= 29;
}
function tokenIsFlowInterfaceOrTypeOrOpaque(token) {
  return token >= 128 && token <= 130;
}
function tokenIsLoop(token) {
  return token >= 86 && token <= 88;
}
function tokenIsKeyword(token) {
  return token >= 54 && token <= 88;
}
function tokenIsOperator(token) {
  return token >= 35 && token <= 55;
}
function tokenIsPostfix(token) {
  return token === 30;
}
function tokenIsPrefix(token) {
  return tokenPrefixes[token];
}
function tokenIsTSTypeOperator(token) {
  return token >= 120 && token <= 122;
}
function tokenIsTSDeclarationStart(token) {
  return token >= 123 && token <= 129;
}
function tokenLabelName(token) {
  return tokenLabels[token];
}
function tokenOperatorPrecedence(token) {
  return tokenBinops[token];
}
function tokenIsRightAssociative(token) {
  return token === 53;
}
function tokenIsTemplate(token) {
  return token >= 20 && token <= 21;
}
function getExportedToken(token) {
  return tokenTypes[token];
}
function isInSupplementarySet(code2, set) {
  let pos = 65536;
  for (let i = 0, length = set.length; i < length; i += 2) {
    pos += set[i];
    if (pos > code2) return false;
    pos += set[i + 1];
    if (pos >= code2) return true;
  }
  return false;
}
function isIdentifierStart(code2) {
  if (code2 < 65) return code2 === 36;
  if (code2 <= 90) return true;
  if (code2 < 97) return code2 === 95;
  if (code2 <= 122) return true;
  if (code2 <= 65535) {
    return code2 >= 170 && bmpIdentifierStart.test(String.fromCharCode(code2));
  }
  return !isNaN(code2) && code2 <= 1114111 && (bmpIdentifierStart.test(String.fromCodePoint(code2)) || isInSupplementarySet(code2, supplementaryIdentifierStartCodes));
}
function isIdentifierChar(code2) {
  if (code2 < 48) return code2 === 36;
  if (code2 < 58) return true;
  if (code2 < 65) return false;
  if (code2 <= 90) return true;
  if (code2 < 97) return code2 === 95;
  if (code2 <= 122) return true;
  if (code2 <= 65535) {
    return code2 >= 170 && bmpIdentifier.test(String.fromCharCode(code2));
  }
  return !isNaN(code2) && code2 <= 1114111 && (bmpIdentifier.test(String.fromCodePoint(code2)) || isInSupplementarySet(code2, supplementaryIdentifierStartCodes) || isInSupplementarySet(code2, supplementaryIdentifierCodes));
}
function isReservedWord(word, inModule) {
  return inModule && word === "await" || word === "enum";
}
function isStrictReservedWord(word, inModule) {
  return isReservedWord(word, inModule) || reservedWordsStrictSet.has(word);
}
function isStrictBindOnlyReservedWord(word) {
  return reservedWordsStrictBindSet.has(word);
}
function isStrictBindReservedWord(word, inModule) {
  return isStrictReservedWord(word, inModule) || isStrictBindOnlyReservedWord(word);
}
function isKeyword(word) {
  return keywords.has(word);
}
function isIteratorStart(current, next, next2) {
  return current === 64 && next === 64 && isIdentifierStart(next2);
}
function canBeReservedWord(word) {
  return reservedWordLikeSet.has(word);
}
function isEsModuleType(bodyElement) {
  return bodyElement.type === "DeclareExportAllDeclaration" || bodyElement.type === "DeclareExportDeclaration" && (!bodyElement.declaration || bodyElement.declaration.type !== "TypeAlias" && bodyElement.declaration.type !== "InterfaceDeclaration");
}
function hasTypeImportKind(node) {
  return node.importKind === "type" || node.importKind === "typeof";
}
function partition(list, test) {
  const list1 = [];
  const list2 = [];
  for (let i = 0; i < list.length; i++) {
    (test(list[i], i, list) ? list1 : list2).push(list[i]);
  }
  return [list1, list2];
}
function isNewLine(code2) {
  switch (code2) {
    case 10:
    case 13:
    case 8232:
    case 8233:
      return true;
    default:
      return false;
  }
}
function hasNewLine(input, start, end) {
  for (let i = start; i < end; i++) {
    if (isNewLine(input.charCodeAt(i))) {
      return true;
    }
  }
  return false;
}
function isWhitespace(code2) {
  switch (code2) {
    case 9:
    case 11:
    case 12:
    case 32:
    case 160:
    case 5760:
    case 8192:
    case 8193:
    case 8194:
    case 8195:
    case 8196:
    case 8197:
    case 8198:
    case 8199:
    case 8200:
    case 8201:
    case 8202:
    case 8239:
    case 8287:
    case 12288:
    case 65279:
      return true;
    default:
      return false;
  }
}
function isFragment(object) {
  return object ? object.type === "JSXOpeningFragment" || object.type === "JSXClosingFragment" : false;
}
function getQualifiedJSXName(object) {
  if (object.type === "JSXIdentifier") {
    return object.name;
  }
  if (object.type === "JSXNamespacedName") {
    return object.namespace.name + ":" + object.name.name;
  }
  if (object.type === "JSXMemberExpression") {
    return getQualifiedJSXName(object.object) + "." + getQualifiedJSXName(object.property);
  }
  throw new Error("Node had unexpected type: " + object.type);
}
function setTrailingComments(node, comments) {
  if (node.trailingComments === void 0) {
    node.trailingComments = comments;
  } else {
    node.trailingComments.unshift(...comments);
  }
}
function setLeadingComments(node, comments) {
  if (node.leadingComments === void 0) {
    node.leadingComments = comments;
  } else {
    node.leadingComments.unshift(...comments);
  }
}
function setInnerComments(node, comments) {
  if (node.innerComments === void 0) {
    node.innerComments = comments;
  } else {
    node.innerComments.unshift(...comments);
  }
}
function adjustInnerComments(node, elements, commentWS) {
  let lastElement = null;
  let i = elements.length;
  while (lastElement === null && i > 0) {
    lastElement = elements[--i];
  }
  if (lastElement === null || lastElement.start > commentWS.start) {
    setInnerComments(node, commentWS.comments);
  } else {
    setTrailingComments(lastElement, commentWS.comments);
  }
}
function readStringContents(type, input, pos, lineStart2, curLine, errors) {
  const initialPos = pos;
  const initialLineStart = lineStart2;
  const initialCurLine = curLine;
  let out = "";
  let firstInvalidLoc = null;
  let chunkStart = pos;
  const {
    length
  } = input;
  for (; ; ) {
    if (pos >= length) {
      errors.unterminated(initialPos, initialLineStart, initialCurLine);
      out += input.slice(chunkStart, pos);
      break;
    }
    const ch = input.charCodeAt(pos);
    if (isStringEnd(type, ch, input, pos)) {
      out += input.slice(chunkStart, pos);
      break;
    }
    if (ch === 92) {
      out += input.slice(chunkStart, pos);
      const res = readEscapedChar(input, pos, lineStart2, curLine, type === "template", errors);
      if (res.ch === null && !firstInvalidLoc) {
        firstInvalidLoc = {
          pos,
          lineStart: lineStart2,
          curLine
        };
      } else {
        out += res.ch;
      }
      ({
        pos,
        lineStart: lineStart2,
        curLine
      } = res);
      chunkStart = pos;
    } else if (ch === 8232 || ch === 8233) {
      ++pos;
      ++curLine;
      lineStart2 = pos;
    } else if (ch === 10 || ch === 13) {
      if (type === "template") {
        out += input.slice(chunkStart, pos) + "\n";
        ++pos;
        if (ch === 13 && input.charCodeAt(pos) === 10) {
          ++pos;
        }
        ++curLine;
        chunkStart = lineStart2 = pos;
      } else {
        errors.unterminated(initialPos, initialLineStart, initialCurLine);
      }
    } else {
      ++pos;
    }
  }
  return {
    pos,
    str: out,
    firstInvalidLoc,
    lineStart: lineStart2,
    curLine
  };
}
function isStringEnd(type, ch, input, pos) {
  if (type === "template") {
    return ch === 96 || ch === 36 && input.charCodeAt(pos + 1) === 123;
  }
  return ch === (type === "double" ? 34 : 39);
}
function readEscapedChar(input, pos, lineStart2, curLine, inTemplate, errors) {
  const throwOnInvalid = !inTemplate;
  pos++;
  const res = (ch2) => ({
    pos,
    ch: ch2,
    lineStart: lineStart2,
    curLine
  });
  const ch = input.charCodeAt(pos++);
  switch (ch) {
    case 110:
      return res("\n");
    case 114:
      return res("\r");
    case 120: {
      let code2;
      ({
        code: code2,
        pos
      } = readHexChar(input, pos, lineStart2, curLine, 2, false, throwOnInvalid, errors));
      return res(code2 === null ? null : String.fromCharCode(code2));
    }
    case 117: {
      let code2;
      ({
        code: code2,
        pos
      } = readCodePoint(input, pos, lineStart2, curLine, throwOnInvalid, errors));
      return res(code2 === null ? null : String.fromCodePoint(code2));
    }
    case 116:
      return res("	");
    case 98:
      return res("\b");
    case 118:
      return res("\v");
    case 102:
      return res("\f");
    case 13:
      if (input.charCodeAt(pos) === 10) {
        ++pos;
      }
    case 10:
      lineStart2 = pos;
      ++curLine;
    case 8232:
    case 8233:
      return res("");
    case 56:
    case 57:
      if (inTemplate) {
        return res(null);
      } else {
        errors.strictNumericEscape(pos - 1, lineStart2, curLine);
      }
    default:
      if (ch >= 48 && ch <= 55) {
        const startPos = pos - 1;
        const match = /^[0-7]+/.exec(input.slice(startPos, pos + 2));
        let octalStr = match[0];
        let octal2 = parseInt(octalStr, 8);
        if (octal2 > 255) {
          octalStr = octalStr.slice(0, -1);
          octal2 = parseInt(octalStr, 8);
        }
        pos += octalStr.length - 1;
        const next = input.charCodeAt(pos);
        if (octalStr !== "0" || next === 56 || next === 57) {
          if (inTemplate) {
            return res(null);
          } else {
            errors.strictNumericEscape(startPos, lineStart2, curLine);
          }
        }
        return res(String.fromCharCode(octal2));
      }
      return res(String.fromCharCode(ch));
  }
}
function readHexChar(input, pos, lineStart2, curLine, len, forceLen, throwOnInvalid, errors) {
  const initialPos = pos;
  let n;
  ({
    n,
    pos
  } = readInt(input, pos, lineStart2, curLine, 16, len, forceLen, false, errors, !throwOnInvalid));
  if (n === null) {
    if (throwOnInvalid) {
      errors.invalidEscapeSequence(initialPos, lineStart2, curLine);
    } else {
      pos = initialPos - 1;
    }
  }
  return {
    code: n,
    pos
  };
}
function readInt(input, pos, lineStart2, curLine, radix, len, forceLen, allowNumSeparator, errors, bailOnError) {
  const start = pos;
  const forbiddenSiblings = radix === 16 ? forbiddenNumericSeparatorSiblings.hex : forbiddenNumericSeparatorSiblings.decBinOct;
  const isAllowedSibling = radix === 16 ? isAllowedNumericSeparatorSibling.hex : radix === 10 ? isAllowedNumericSeparatorSibling.dec : radix === 8 ? isAllowedNumericSeparatorSibling.oct : isAllowedNumericSeparatorSibling.bin;
  let invalid = false;
  let total = 0;
  for (let i = 0, e = len == null ? Infinity : len; i < e; ++i) {
    const code2 = input.charCodeAt(pos);
    let val;
    if (code2 === 95 && allowNumSeparator !== "bail") {
      const prev = input.charCodeAt(pos - 1);
      const next = input.charCodeAt(pos + 1);
      if (!allowNumSeparator) {
        if (bailOnError) return {
          n: null,
          pos
        };
        errors.numericSeparatorInEscapeSequence(pos, lineStart2, curLine);
      } else if (Number.isNaN(next) || !isAllowedSibling(next) || forbiddenSiblings.has(prev)) {
        if (bailOnError) return {
          n: null,
          pos
        };
        errors.unexpectedNumericSeparator(pos, lineStart2, curLine);
      }
      ++pos;
      continue;
    }
    if (code2 >= 97) {
      val = code2 - 97 + 10;
    } else if (code2 >= 65) {
      val = code2 - 65 + 10;
    } else if (_isDigit(code2)) {
      val = code2 - 48;
    } else {
      val = Infinity;
    }
    if (val >= radix) {
      if (val <= 9) {
        if (bailOnError) return {
          n: null,
          pos
        };
        errors.invalidDigit(pos, lineStart2, curLine, radix);
        val = 0;
      } else if (forceLen) {
        val = 0;
        invalid = true;
      } else {
        break;
      }
    }
    ++pos;
    total = total * radix + val;
  }
  if (pos === start || len != null && pos - start !== len || invalid) {
    return {
      n: null,
      pos
    };
  }
  return {
    n: total,
    pos
  };
}
function readCodePoint(input, pos, lineStart2, curLine, throwOnInvalid, errors) {
  const ch = input.charCodeAt(pos);
  let code2;
  if (ch === 123) {
    ++pos;
    const rightCurlyBracePos = input.indexOf("}", pos);
    if (rightCurlyBracePos === -1) {
      if (throwOnInvalid) {
        errors.invalidEscapeSequence(pos, lineStart2, curLine);
      }
      return {
        code: null,
        pos
      };
    }
    ({
      code: code2,
      pos
    } = readHexChar(input, pos, lineStart2, curLine, rightCurlyBracePos - pos, true, throwOnInvalid, errors));
    ++pos;
    if (code2 !== null && code2 > 1114111) {
      if (throwOnInvalid) {
        errors.invalidCodePoint(pos, lineStart2, curLine);
      }
      return {
        code: null,
        pos
      };
    }
  } else {
    ({
      code: code2,
      pos
    } = readHexChar(input, pos, lineStart2, curLine, 4, false, throwOnInvalid, errors));
  }
  return {
    code: code2,
    pos
  };
}
function buildPosition(pos, lineStart2, curLine) {
  return new Position(curLine, pos - lineStart2, pos);
}
function lookupKeyword(word, firstCode) {
  const {
    length
  } = word;
  if (length > maxKeywordLength || firstCode >= 128) return void 0;
  const bucket = keywordBuckets[length << 7 | firstCode];
  if (bucket !== void 0) {
    for (let i = 0; i < bucket.length; i += 2) {
      if (bucket[i] === word) return bucket[i + 1];
    }
  }
  return void 0;
}
function newArrowHeadScope() {
  return new ArrowHeadParsingScope(1);
}
function newAsyncArrowScope() {
  return new ArrowHeadParsingScope(2);
}
function functionFlags(isAsync, isGenerator) {
  return (isAsync ? 2 : 0) | (isGenerator ? 1 : 0);
}
function createExportedTokens(tokens) {
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    const {
      type
    } = token;
    if (typeof type === "number") {
      token.type = getExportedToken(type);
    }
  }
  return tokens;
}
function nonNull(x) {
  if (x == null) {
    throw new Error(`Unexpected ${x} value.`);
  }
  return x;
}
function assert(x) {
  if (!x) {
    throw new Error("Assert fail");
  }
}
function keywordTypeFromName(value) {
  switch (value) {
    case "any":
      return "TSAnyKeyword";
    case "boolean":
      return "TSBooleanKeyword";
    case "bigint":
      return "TSBigIntKeyword";
    case "never":
      return "TSNeverKeyword";
    case "number":
      return "TSNumberKeyword";
    case "object":
      return "TSObjectKeyword";
    case "string":
      return "TSStringKeyword";
    case "symbol":
      return "TSSymbolKeyword";
    case "undefined":
      return "TSUndefinedKeyword";
    case "unknown":
      return "TSUnknownKeyword";
    default:
      return void 0;
  }
}
function tsIsAccessModifier(modifier) {
  return modifier === "private" || modifier === "public" || modifier === "protected";
}
function tsIsVarianceAnnotations(modifier) {
  return modifier === "in" || modifier === "out";
}
function tsIsEntityName(node) {
  if (node.extra?.parenthesized) {
    return false;
  }
  switch (node.type) {
    case "Identifier":
      return true;
    case "MemberExpression":
      return !node.computed && tsIsEntityName(node.object);
    case "TSInstantiationExpression":
      return tsIsEntityName(node.expression);
    default:
      return false;
  }
}
function tsIsTypeCast(node) {
  switch (node.type) {
    case "TSAsExpression":
    case "TSSatisfiesExpression":
    case "TSNonNullExpression":
    case "TSTypeAssertion":
      return true;
    default:
      return false;
  }
}
function tsIsInvalidArrowParamsError(error, returnTypeStart) {
  if (error.pos >= returnTypeStart) return false;
  switch (error.reasonCode) {
    case "AwaitBindingIdentifier":
    case "AwaitExpressionFormalParameter":
    case "IllegalLanguageModeDirective":
    case "ParamDupe":
    case "StrictEvalArgumentsBinding":
    case "VarRedeclaration":
    case "YieldInParameter":
      return false;
    default:
      return true;
  }
}
function tsHasUnambiguousArrowParams(params) {
  if (!params?.length) return true;
  let first = params[0];
  if (first?.type === "AssignmentPattern" || first?.type === "AssignmentExpression") {
    first = first.left;
  }
  switch (first?.type) {
    case "RestElement":
    case "SpreadElement":
      return true;
    case "TSTypeCastExpression":
      return first.expression.type === "Identifier" || first.expression.type === "ThisExpression";
    case "Identifier":
      return !!first.typeAnnotation || !!first.optional;
    default:
      return false;
  }
}
function isPossiblyLiteralEnum(expression) {
  if (expression.type !== "MemberExpression") return false;
  const {
    computed,
    property
  } = expression;
  if (computed && property.type !== "StringLiteral" && (property.type !== "TemplateLiteral" || property.expressions.length > 0)) {
    return false;
  }
  return isUncomputedMemberExpressionChain(expression.object);
}
function isValidAmbientConstInitializer(expression, estree2) {
  const {
    type
  } = expression;
  if (expression.extra?.parenthesized) {
    return false;
  }
  if (estree2) {
    if (type === "Literal") {
      const {
        value
      } = expression;
      if (typeof value === "string" || typeof value === "boolean") {
        return true;
      }
    }
  } else {
    if (type === "StringLiteral" || type === "BooleanLiteral") {
      return true;
    }
  }
  if (isNumber(expression, estree2) || isNegativeNumber(expression, estree2)) {
    return true;
  }
  if (type === "TemplateLiteral" && expression.expressions.length === 0) {
    return true;
  }
  if (isPossiblyLiteralEnum(expression)) {
    return true;
  }
  return false;
}
function isNumber(expression, estree2) {
  if (estree2) {
    return expression.type === "Literal" && (typeof expression.value === "number" || "bigint" in expression);
  }
  return expression.type === "NumericLiteral" || expression.type === "BigIntLiteral";
}
function isNegativeNumber(expression, estree2) {
  if (expression.type === "UnaryExpression") {
    const {
      operator,
      argument
    } = expression;
    if (operator === "-" && isNumber(argument, estree2)) {
      return true;
    }
  }
  return false;
}
function isUncomputedMemberExpressionChain(expression) {
  if (expression.type === "Identifier") return true;
  if (expression.type !== "MemberExpression" || expression.computed) {
    return false;
  }
  return isUncomputedMemberExpressionChain(expression.object);
}
function buildModifiersMap(allowed, disallow = []) {
  const map = /* @__PURE__ */ new Map();
  for (const modifier of allowed) {
    map.set(modifier, true);
  }
  for (const modifier of disallow) {
    map.set(modifier, false);
  }
  return map;
}
function validatePlugins(pluginsMap) {
  if (pluginsMap.has("decorators")) {
    if (pluginsMap.has("decorators-legacy")) {
      throw new Error("Cannot use the decorators and decorators-legacy plugin together");
    }
  }
  if (pluginsMap.has("flow") && pluginsMap.has("typescript")) {
    throw new Error("Cannot combine flow and typescript plugins.");
  }
  if (pluginsMap.has("placeholders") && pluginsMap.has("v8intrinsic")) {
    throw new Error("Cannot combine placeholders and v8intrinsic plugins.");
  }
  if (pluginsMap.has("pipelineOperator")) {
    const proposal = pluginsMap.get("pipelineOperator").proposal;
    if (!PIPELINE_PROPOSALS.includes(proposal)) {
      const proposalList = PIPELINE_PROPOSALS.map((p) => `"${p}"`).join(", ");
      throw new Error(`"pipelineOperator" requires "proposal" option whose value must be one of: ${proposalList}.`);
    }
    if (proposal === "hack") {
      if (pluginsMap.has("placeholders")) {
        throw new Error("Cannot combine placeholders plugin and Hack-style pipes.");
      }
      if (pluginsMap.has("v8intrinsic")) {
        throw new Error("Cannot combine v8intrinsic plugin and Hack-style pipes.");
      }
      const topicToken = pluginsMap.get("pipelineOperator").topicToken;
      if (!TOPIC_TOKENS.includes(topicToken)) {
        const tokenList = TOPIC_TOKENS.map((t) => `"${t}"`).join(", ");
        throw new Error(`"pipelineOperator" in "proposal": "hack" mode also requires a "topicToken" option whose value must be one of: ${tokenList}.`);
      }
    }
  }
  if (pluginsMap.has("moduleAttributes")) {
    throw new Error("`moduleAttributes` has been removed in Babel 8, please migrate to import attributes instead.");
  }
  if (pluginsMap.has("importAssertions")) {
    throw new Error("`importAssertions` has been removed in Babel 8, please use import attributes instead.");
  }
  if (pluginsMap.has("deprecatedImportAssert")) {
    console.warn("`deprecatedImportAssert` has been removed in Babel 8, please use import attributes instead.");
  } else if (pluginsMap.has("importAttributes") && pluginsMap.get("importAttributes").deprecatedAssertSyntax) {
    console.warn("The 'importAttributes' plugin has been removed in Babel 8. Please migrate any usage of `assert`-style attributes to `with`.");
  }
  if (pluginsMap.has("recordAndTuple")) {
    throw new Error("The 'recordAndTuple' plugin has been removed in Babel 8. Please remove it from your configuration.");
  }
  if (pluginsMap.has("asyncDoExpressions") && !pluginsMap.has("doExpressions")) {
    const error = new Error("'asyncDoExpressions' requires 'doExpressions', please add 'doExpressions' to parser plugins.");
    error.missingPlugins = "doExpressions";
    throw error;
  }
  if (pluginsMap.has("optionalChainingAssign") && pluginsMap.get("optionalChainingAssign").version !== "2023-07") {
    throw new Error("The 'optionalChainingAssign' plugin requires a 'version' option, representing the last proposal update. Currently, the only supported value is '2023-07'.");
  }
  if (pluginsMap.has("discardBinding") && pluginsMap.get("discardBinding").syntaxType !== "void") {
    throw new Error("The 'discardBinding' plugin requires a 'syntaxType' option. Currently the only supported value is 'void'.");
  }
  if (pluginsMap.has("decimal")) {
    throw new Error("The 'decimal' plugin has been removed in Babel 8. Please remove it from your configuration.");
  }
  if (pluginsMap.has("importReflection")) {
    throw new Error("The 'importReflection' plugin has been removed in Babel 8. Use 'sourcePhaseImports' instead, and replace 'import module' with 'import source' in your code.");
  }
  if (pluginsMap.has("deferredReexports") && !pluginsMap.has("deferredImportEvaluation")) {
    throw new Error("The 'deferredReexports' plugin requires 'deferredImportEvaluation'.");
  }
}
function parse(input, options) {
  if (options?.sourceType === "unambiguous") {
    options = {
      ...options
    };
    try {
      options.sourceType = "module";
      const parser = getParser(options, input);
      const ast = parser.parse();
      if (parser.sawUnambiguousESM) {
        return ast;
      }
      if (parser.ambiguousScriptDifferentAst) {
        try {
          options.sourceType = "script";
          return getParser(options, input).parse();
        } catch {
        }
      } else {
        ast.program.sourceType = "script";
      }
      return ast;
    } catch (moduleError) {
      try {
        options.sourceType = "script";
        return getParser(options, input).parse();
      } catch {
      }
      throw moduleError;
    }
  } else {
    return getParser(options, input).parse();
  }
}
function generateExportedTokenTypes(internalTokenTypes) {
  const tokenTypes2 = {};
  for (const typeName of Object.keys(internalTokenTypes)) {
    tokenTypes2[typeName] = getExportedToken(internalTokenTypes[typeName]);
  }
  return tokenTypes2;
}
function getParser(options, input) {
  let cls = Parser;
  const pluginsMap = /* @__PURE__ */ new Map();
  if (options?.plugins) {
    for (const plugin of options.plugins) {
      let name, opts;
      if (typeof plugin === "string") {
        name = plugin;
      } else {
        [name, opts] = plugin;
      }
      if (!pluginsMap.has(name)) {
        pluginsMap.set(name, opts || {});
      }
    }
    validatePlugins(pluginsMap);
    cls = getParserClass(pluginsMap);
  }
  return new cls(options, input, pluginsMap);
}
function getParserClass(pluginsMap) {
  const pluginList = [];
  for (const name of mixinPluginNames) {
    if (pluginsMap.has(name)) {
      pluginList.push(name);
    }
  }
  const key = pluginList.join("|");
  let cls = parserClassCache.get(key);
  if (!cls) {
    cls = Parser;
    for (const plugin of pluginList) {
      cls = mixinPlugins[plugin](cls);
    }
    parserClassCache.set(key, cls);
  }
  return cls;
}
var Position, SourceLocation, code, ModuleErrors, NodeDescriptions, toNodeDescription, StandardErrors, StrictModeErrors, ParseExpressionErrors, UnparenthesizedPipeBodyDescriptions, PipelineOperatorErrors, FunctionBindErrors, Errors, estree, beforeExpr, startsExpr, isLoop, isAssign, prefix, postfix, ExportedTokenType, keywords$1, tokenTypeCounter, tokenTypes, tokenLabels, tokenBinops, tokenBeforeExprs, tokenStartsExprs, tokenPrefixes, tt, TokContext, types, bmpIdentifierStart, bmpIdentifier, supplementaryIdentifierStartCodes, supplementaryIdentifierCodes, reservedWords, keywords, reservedWordsStrictSet, reservedWordsStrictBindSet, reservedWordLikeSet, Scope, ScopeHandler, FlowScope, FlowScopeHandler, reservedTypes, FlowErrorTemplates, FlowErrors, exportSuggestions, FLOW_PRAGMA_REGEX, flow, entities, lineBreakG, skipWhiteSpace, skipWhiteSpaceAnnexB, skipWhiteSpaceInLine, JsxErrorTemplates, JsxErrors, jsx, TypeScriptScope, TypeScriptScopeHandler, BaseParser, CommentsParser, State, _isDigit, forbiddenNumericSeparatorSiblings, isAllowedNumericSeparatorSibling, VALID_REGEX_FLAGS, Token, locDataCache, asciiIdentifierChar, keywordBuckets, maxKeywordLength, Tokenizer, ClassScope, ClassScopeHandler, ExpressionScope, ArrowHeadParsingScope, ExpressionScopeHandler, sharedExpressionScope, parameterDeclarationScope, initializerScope, ProductionParameterHandler, UtilParser, ExpressionErrors, Node, NodePrototype, NodeUtils, unwrapParenthesizedExpression, LValParser, ExpressionParser, loopLabel, switchLabel, loneSurrogate, keywordRelationalOperator, keywordLikeWord, StatementParser, keywordAndTSRelationalOperator, TSErrorTemplates, TSErrors, ClassMemberModifiers, IndexSignatureModifiers, BindingElementModifiers, AccessModifiers, typescript, PlaceholderErrorTemplates, PlaceholderErrors, placeholders, v8intrinsic, PIPELINE_PROPOSALS, TOPIC_TOKENS, mixinPlugins, mixinPluginNames, Parser, tokTypes, parserClassCache;
var init_lib = __esm({
  "node_modules/@babel/parser/lib/index.js"() {
    "use strict";
    Position = class {
      constructor(line, col, index) {
        this.line = void 0;
        this.column = void 0;
        if (index !== void 0) this.index = void 0;
        this.line = line;
        this.column = col;
        if (index !== void 0) this.index = index;
      }
    };
    SourceLocation = class {
      start;
      end;
      filename;
      identifierName;
      constructor(start, end) {
        this.start = start;
        this.end = end;
      }
    };
    code = "BABEL_PARSER_SOURCETYPE_MODULE_REQUIRED";
    ModuleErrors = {
      ImportMetaOutsideModule: {
        message: `import.meta may appear only with 'sourceType: "module"'`,
        code
      },
      ImportOutsideModule: {
        message: `'import' and 'export' may appear only with 'sourceType: "module"'`,
        code
      }
    };
    NodeDescriptions = {
      ArrayPattern: "array destructuring pattern",
      AssignmentExpression: "assignment expression",
      AssignmentPattern: "assignment expression",
      ArrowFunctionExpression: "arrow function expression",
      ConditionalExpression: "conditional expression",
      CatchClause: "catch clause",
      ForOfStatement: "for-of statement",
      ForInStatement: "for-in statement",
      ForStatement: "for-loop",
      FormalParameters: "function parameter list",
      Identifier: "identifier",
      ImportSpecifier: "import specifier",
      ImportDefaultSpecifier: "import default specifier",
      ImportNamespaceSpecifier: "import namespace specifier",
      ObjectPattern: "object destructuring pattern",
      ParenthesizedExpression: "parenthesized expression",
      RestElement: "rest element",
      UpdateExpression: {
        true: "prefix operation",
        false: "postfix operation"
      },
      VariableDeclarator: "variable declaration",
      YieldExpression: "yield expression"
    };
    toNodeDescription = (node) => node.type === "UpdateExpression" ? NodeDescriptions.UpdateExpression[`${node.prefix}`] : NodeDescriptions[node.type];
    StandardErrors = {
      AccessorIsGenerator: ({
        kind
      }) => `A ${kind}ter cannot be a generator.`,
      ArgumentsInClass: "'arguments' is only allowed in functions and class methods.",
      AsyncFunctionInSingleStatementContext: "Async functions can only be declared at the top level or inside a block.",
      AwaitBindingIdentifier: "Can not use 'await' as identifier inside an async function.",
      AwaitBindingIdentifierInStaticBlock: "Can not use 'await' as identifier inside a static block.",
      AwaitExpressionFormalParameter: "'await' is not allowed in async function parameters.",
      AwaitUsingNotInAsyncContext: "'await using' is only allowed within async functions and at the top levels of modules.",
      AwaitNotInAsyncContext: "'await' is only allowed within async functions and at the top levels of modules.",
      BadGetterArity: "A 'get' accessor must not have any formal parameters.",
      BadSetterArity: "A 'set' accessor must have exactly one formal parameter.",
      BadSetterRestParameter: "A 'set' accessor function argument must not be a rest parameter.",
      ConstructorClassField: "Classes may not have a field named 'constructor'.",
      ConstructorClassPrivateField: "Classes may not have a private field named '#constructor'.",
      ConstructorIsAccessor: "Class constructor may not be an accessor.",
      ConstructorIsAsync: "Constructor can't be an async function.",
      ConstructorIsGenerator: "Constructor can't be a generator.",
      DeclarationMissingInitializer: ({
        kind
      }) => `Missing initializer in ${kind} declaration.`,
      DecoratorArgumentsOutsideParentheses: "Decorator arguments must be moved inside parentheses: use '@(decorator(args))' instead of '@(decorator)(args)'.",
      DecoratorsBeforeAfterExport: "Decorators can be placed *either* before or after the 'export' keyword, but not in both locations at the same time.",
      DecoratorConstructor: "Decorators can't be used with a constructor. Did you mean '@dec class { ... }'?",
      DecoratorSemicolon: "Decorators must not be followed by a semicolon.",
      DecoratorStaticBlock: "Decorators can't be used with a static block.",
      DeferImportRequiresNamespace: 'Only `import defer * as x from "./module"` is valid.',
      DeferExportInvalidAll: '`export defer * from "./module"` is invalid. Explicitly list the re-exported names.',
      DeletePrivateField: "Deleting a private field is not allowed.",
      DestructureNamedImport: "ES2015 named imports do not destructure. Use another statement for destructuring after the import.",
      DuplicateConstructor: "Duplicate constructor in the same class.",
      DuplicateDefaultExport: "Only one default export allowed per module.",
      DuplicateExport: ({
        exportName
      }) => `\`${exportName}\` has already been exported. Exported identifiers must be unique.`,
      DuplicateProto: "Redefinition of __proto__ property.",
      DuplicateRegExpFlags: "Duplicate regular expression flag.",
      ElementAfterRest: "Rest element must be last element.",
      EscapedCharNotAnIdentifier: "Invalid Unicode escape.",
      ExportBindingIsString: ({
        localName,
        exportName,
        typeModifierIn
      }) => `A string literal cannot be used as an exported binding without \`from\`.
- Did you mean \`export ${typeModifierIn === "declaration" ? "type " : ""}{ ${typeModifierIn === "specifier" ? "type " : ""}'${localName}' as '${exportName}' } from 'some-module'\`?`,
      ExportDefaultFromAsIdentifier: "'from' is not allowed as an identifier after 'export default'.",
      FilteredNamespaceDuplicateName: ({
        name
      }) => `Duplicate name '${name}' in filtered namespace.`,
      FilteredNamespaceRename: "Names in a filtered namespace cannot be renamed using `as`.",
      FilteredNamespaceTypeModifier: "Names in a filtered namespace cannot have a type modifier.",
      ForInOfLoopInitializer: ({
        type
      }) => `'${type === "ForInStatement" ? "for-in" : "for-of"}' loop variable declaration may not have an initializer.`,
      ForInUsing: "For-in loop may not start with 'using' declaration.",
      ForOfAsync: "The left-hand side of a for-of loop may not be 'async'.",
      ForOfLet: "The left-hand side of a for-of loop may not start with 'let'.",
      GeneratorInSingleStatementContext: "Generators can only be declared at the top level or inside a block.",
      IllegalBreakContinue: ({
        type
      }) => `Unsyntactic ${type === "BreakStatement" ? "break" : "continue"}.`,
      IllegalLanguageModeDirective: "Illegal 'use strict' directive in function with non-simple parameter list.",
      IllegalReturn: "'return' outside of function.",
      ImportBindingIsString: ({
        importName
      }) => `A string literal cannot be used as an imported binding.
- Did you mean \`import { "${importName}" as foo }\`?`,
      ImportCallArity: ({
        phase,
        sync
      }) => `\`import${phase ? `.${phase}` : sync ? ".sync" : ""}()\` requires exactly one or two arguments.`,
      ImportCallNotNewExpression: ({
        phase,
        sync
      }) => `Cannot use new with import${phase ? `.${phase}` : sync ? ".sync" : ""}().`,
      ImportCallSpreadArgument: ({
        phase,
        sync
      }) => `\`...\` is not allowed in \`import${phase ? `.${phase}` : sync ? ".sync" : ""}()\`.`,
      IncompatibleRegExpUVFlags: "The 'u' and 'v' regular expression flags cannot be enabled at the same time.",
      InvalidBigIntLiteral: "Invalid BigIntLiteral.",
      InvalidCodePoint: "Code point out of bounds.",
      InvalidCoverDiscardElement: "'void' must be followed by an expression when not used in a binding position.",
      InvalidCoverInitializedName: "Invalid shorthand property initializer.",
      InvalidDigit: ({
        radix
      }) => `Expected number in radix ${radix}.`,
      InvalidEscapeSequence: "Bad character escape sequence.",
      InvalidEscapeSequenceTemplate: "Invalid escape sequence in template.",
      InvalidEscapedReservedWord: ({
        reservedWord
      }) => `Escape sequence in keyword ${reservedWord}.`,
      InvalidIdentifier: ({
        identifierName
      }) => `Invalid identifier ${identifierName}.`,
      InvalidLhs: ({
        ancestor
      }) => `Invalid left-hand side in ${toNodeDescription(ancestor)}.`,
      InvalidLhsBinding: ({
        ancestor
      }) => `Binding invalid left-hand side in ${toNodeDescription(ancestor)}.`,
      InvalidLhsOptionalChaining: ({
        ancestor
      }) => `Invalid optional chaining in the left-hand side of ${toNodeDescription(ancestor)}.`,
      InvalidOrMissingExponent: "Floating-point numbers require a valid exponent after the 'e'.",
      InvalidOrUnexpectedToken: ({
        unexpected
      }) => `Unexpected character '${unexpected}'.`,
      InvalidParenthesizedAssignment: "Invalid parenthesized assignment pattern.",
      InvalidPrivateFieldResolution: ({
        identifierName
      }) => `Private name #${identifierName} is not defined.`,
      InvalidPropertyBindingPattern: "Binding member expression.",
      InvalidRestAssignmentPattern: "Invalid rest operator's argument.",
      LabelRedeclaration: ({
        labelName
      }) => `Label '${labelName}' is already declared.`,
      LetInLexicalBinding: "'let' is disallowed as a lexically bound name.",
      LineTerminatorBeforeArrow: "No line break is allowed before '=>'.",
      MalformedRegExpFlags: "Invalid regular expression flag.",
      MissingClassName: "A class name is required.",
      MissingEqInAssignment: "Only '=' operator can be used for specifying default value.",
      MissingSemicolon: "Missing semicolon.",
      MissingPlugin: ({
        missingPlugin
      }) => `This experimental syntax requires enabling the parser plugin: ${missingPlugin.map((name) => JSON.stringify(name)).join(", ")}.`,
      MissingOneOfPlugins: ({
        missingPlugin
      }) => `This experimental syntax requires enabling one of the following parser plugin(s): ${missingPlugin.map((name) => JSON.stringify(name)).join(", ")}.`,
      MissingUnicodeEscape: "Expecting Unicode escape sequence \\uXXXX.",
      MixingCoalesceWithLogical: "Nullish coalescing operator(??) requires parens when mixing with logical operators.",
      ModuleAttributeInvalidValue: "Only string literals are allowed as module attribute values.",
      ModuleAttributesWithDuplicateKeys: ({
        key
      }) => `Duplicate key "${key}" is not allowed in module attributes.`,
      ModuleExportNameHasLoneSurrogate: ({
        surrogateCharCode
      }) => `An export name cannot include a lone surrogate, found '\\u${surrogateCharCode.toString(16)}'.`,
      ModuleExportUndefined: ({
        localName
      }) => `Export '${localName}' is not defined.`,
      MultipleDefaultsInSwitch: "Multiple default clauses.",
      NewlineAfterThrow: "Illegal newline after throw.",
      NoCatchOrFinally: "Missing catch or finally clause.",
      NumberIdentifier: "Identifier directly after number.",
      NumericSeparatorInEscapeSequence: "Numeric separators are not allowed inside unicode escape sequences or hex escape sequences.",
      ObsoleteAwaitStar: "'await*' has been removed from the async functions proposal. Use Promise.all() instead.",
      OptionalChainingNoNew: "Constructors in/after an Optional Chain are not allowed.",
      OptionalChainingNoTemplate: "Tagged Template Literals are not allowed in optionalChain.",
      OverrideOnConstructor: "'override' modifier cannot appear on a constructor declaration.",
      ParamDupe: "Argument name clash.",
      PatternHasAccessor: "Object pattern can't contain getter or setter.",
      PatternHasMethod: "Object pattern can't contain methods.",
      PrivateInExpectedIn: ({
        identifierName
      }) => `Private names are only allowed in property accesses (\`obj.#${identifierName}\`) or in \`in\` expressions (\`#${identifierName} in obj\`).`,
      PrivateNameRedeclaration: ({
        identifierName
      }) => `Duplicate private name #${identifierName}.`,
      RestTrailingComma: "Unexpected trailing comma after rest element.",
      SloppyFunction: "In non-strict mode code, functions can only be declared at top level or inside a block.",
      SloppyFunctionAnnexB: "In non-strict mode code, functions can only be declared at top level, inside a block, or as the body of an if statement.",
      SourcePhaseImportRequiresDefault: 'Only `import source x from "./module"` is valid.',
      StaticPrototype: "Classes may not have static property named prototype.",
      SuperCallNotNewExpression: "Cannot use new with super(...).",
      SuperNotAllowed: "`super()` is only valid inside a class constructor of a subclass. Maybe a typo in the method name ('constructor') or not extending another class?",
      SuperPrivateField: "Private fields can't be accessed on super.",
      TrailingDecorator: "Decorators must be attached to a class element.",
      UnexpectedArgumentPlaceholder: "Unexpected argument placeholder.",
      UnexpectedDigitAfterHash: "Unexpected digit after hash token.",
      UnexpectedImportExport: "'import' and 'export' may only appear at the top level.",
      UnexpectedKeyword: ({
        keyword
      }) => `Unexpected keyword '${keyword}'.`,
      UnexpectedLeadingDecorator: "Leading decorators must be attached to a class declaration.",
      UnexpectedLexicalDeclaration: "Lexical declaration cannot appear in a single-statement context.",
      UnexpectedNewTarget: "`new.target` can only be used in functions or class properties.",
      UnexpectedNumericSeparator: "A numeric separator is only allowed between two digits.",
      UnexpectedPrivateField: "Unexpected private name.",
      UnexpectedReservedWord: ({
        reservedWord
      }) => `Unexpected reserved word '${reservedWord}'.`,
      UnexpectedSuper: "'super' is only allowed in object methods and classes.",
      UnexpectedToken: ({
        expected,
        unexpected
      }) => `Unexpected token${unexpected ? ` '${unexpected}'.` : ""}${expected ? `, expected "${expected}"` : ""}`,
      UnexpectedTokenUnaryExponentiation: "Illegal expression. Wrap left hand side or entire exponentiation in parentheses.",
      UnexpectedUsingDeclaration: "Using declaration cannot appear in the top level when source type is `script` or in the bare case statement.",
      UnexpectedVoidPattern: "Unexpected void binding.",
      UnsupportedDecoratorExport: "A decorated export must export a class declaration.",
      UnsupportedDefaultExport: "Only expressions, functions or classes are allowed as the `default` export.",
      UnsupportedImport: "`import` can only be used in `import()` or `import.meta`.",
      UnsupportedMetaProperty: ({
        target,
        onlyValidPropertyName
      }) => `The only valid meta property for ${target} is ${target}.${onlyValidPropertyName}.`,
      UnsupportedParameterDecorator: "Decorators cannot be used to decorate parameters.",
      UnsupportedPropertyDecorator: "Decorators cannot be used to decorate object literal properties.",
      UnsupportedSuper: "'super' can only be used with function calls (i.e. super()) or in property accesses (i.e. super.prop or super[prop]).",
      UnterminatedComment: "Unterminated comment.",
      UnterminatedRegExp: "Unterminated regular expression.",
      UnterminatedString: "Unterminated string constant.",
      UnterminatedTemplate: "Unterminated template.",
      UsingDeclarationExport: "Using declaration cannot be exported.",
      UsingDeclarationHasBindingPattern: "Using declaration cannot have destructuring patterns.",
      VarRedeclaration: ({
        identifierName
      }) => `Identifier '${identifierName}' has already been declared.`,
      VoidPatternCatchClauseParam: "A void binding can not be the catch clause parameter. Use `try { ... } catch { ... }` if you want to discard the caught error.",
      VoidPatternInitializer: "A void binding may not have an initializer.",
      YieldBindingIdentifier: "Can not use 'yield' as identifier inside a generator.",
      YieldInParameter: "Yield expression is not allowed in formal parameters.",
      YieldNotInGeneratorFunction: "'yield' is only allowed within generator functions.",
      ZeroDigitNumericSeparator: "Numeric separator can not be used after leading 0."
    };
    StrictModeErrors = {
      StrictDelete: "Deleting local variable in strict mode.",
      StrictEvalArguments: ({
        referenceName
      }) => `Assigning to '${referenceName}' in strict mode.`,
      StrictEvalArgumentsBinding: ({
        bindingName
      }) => `Binding '${bindingName}' in strict mode.`,
      StrictFunction: "In strict mode code, functions can only be declared at top level or inside a block.",
      StrictNumericEscape: "The only valid numeric escape in strict mode is '\\0'.",
      StrictOctalLiteral: "Legacy octal literals are not allowed in strict mode.",
      StrictWith: "'with' in strict mode."
    };
    ParseExpressionErrors = {
      ParseExpressionEmptyInput: "Unexpected parseExpression() input: The input is empty or contains only comments.",
      ParseExpressionExpectsEOF: ({
        unexpected
      }) => `Unexpected parseExpression() input: The input should contain exactly one expression, but the first expression is followed by the unexpected character \`${String.fromCodePoint(unexpected)}\`.`
    };
    UnparenthesizedPipeBodyDescriptions = /* @__PURE__ */ new Set(["ArrowFunctionExpression", "AssignmentExpression", "ConditionalExpression", "YieldExpression"]);
    PipelineOperatorErrors = {
      PipeTopicRequiresHackPipes: 'Topic references are only supported when using the `"proposal": "hack"` version of the pipeline proposal.',
      PipeTopicUnbound: "Topic reference is unbound; it must be inside a pipe body.",
      PipeTopicUnconfiguredToken: ({
        token
      }) => `Invalid topic token ${token}. In order to use ${token} as a topic reference, the pipelineOperator plugin must be configured with { "proposal": "hack", "topicToken": "${token}" }.`,
      PipeTopicUnused: "Hack-style pipe body does not contain a topic reference; Hack-style pipes must use topic at least once.",
      PipeUnparenthesizedBody: ({
        type
      }) => `Hack-style pipe body cannot be an unparenthesized ${toNodeDescription({
        type
      })}; please wrap it in parentheses.`,
      PipelineUnparenthesized: "Cannot mix binary operator with solo-await F#-style pipeline. Please wrap the pipeline in parentheses."
    };
    FunctionBindErrors = {
      UnsupportedBind: "Binding should be performed on object property.",
      UnsupportedBindRHS: "The right-hand side of binding can not be super or import."
    };
    Errors = {
      ...ParseErrorEnum(ModuleErrors),
      ...ParseErrorEnum(StandardErrors),
      ...ParseErrorEnum(StrictModeErrors),
      ...ParseErrorEnum(ParseExpressionErrors),
      ...ParseErrorEnum`pipelineOperator`(PipelineOperatorErrors),
      ...ParseErrorEnum`functionBind`(FunctionBindErrors)
    };
    estree = (superClass) => class ESTreeParserMixin extends superClass {
      createPosition(loc) {
        return new Position(loc.line, loc.column);
      }
      parse() {
        const file = super.parse();
        if (this.optionFlags & 512) {
          file.tokens = file.tokens.map(function(token) {
            const {
              start,
              end
            } = token.loc;
            token.loc.start = new Position(start.line, start.column);
            token.loc.end = new Position(end.line, end.column);
            return token;
          });
        }
        return file;
      }
      parseRegExpLiteral({
        pattern,
        flags
      }) {
        let regex = null;
        try {
          regex = new RegExp(pattern, flags);
        } catch (_) {
        }
        const node = this.estreeParseLiteral(regex);
        node.regex = {
          pattern,
          flags
        };
        return node;
      }
      parseBigIntLiteral(value) {
        let bigInt;
        try {
          bigInt = BigInt(value);
        } catch {
          bigInt = null;
        }
        const node = this.estreeParseLiteral(bigInt);
        node.bigint = node.value !== null ? String(node.value) : value;
        return node;
      }
      estreeParseLiteral(value) {
        return this.parseLiteral(value, "Literal");
      }
      parseStringLiteral(value) {
        return this.estreeParseLiteral(value);
      }
      parseNumericLiteral(value) {
        return this.estreeParseLiteral(value);
      }
      parseNullLiteral() {
        return this.estreeParseLiteral(null);
      }
      parseBooleanLiteral(value) {
        return this.estreeParseLiteral(value);
      }
      estreeParseChainExpression(node, endNode) {
        const chain = this.startNodeAtNode(node);
        chain.expression = node;
        return this.finishNodeAtNode(chain, "ChainExpression", endNode);
      }
      directiveToStmt(directive) {
        const expression = directive.value;
        delete directive.value;
        this.castNodeTo(expression, "Literal");
        expression.raw = expression.extra.raw;
        expression.value = expression.extra.expressionValue;
        const stmt = this.castNodeTo(directive, "ExpressionStatement");
        stmt.expression = expression;
        stmt.directive = expression.extra.rawValue;
        delete expression.extra;
        return stmt;
      }
      fillOptionalPropertiesForTSESLint(node) {
      }
      cloneEstreeStringLiteral(node) {
        const {
          start,
          end,
          loc,
          range,
          raw,
          value
        } = node;
        const cloned = Object.create(node.constructor.prototype);
        cloned.type = "Literal";
        cloned.start = start;
        cloned.end = end;
        cloned.loc = loc;
        cloned.range = range;
        cloned.raw = raw;
        cloned.value = value;
        return cloned;
      }
      initFunction(node, isAsync) {
        super.initFunction(node, isAsync);
        node.expression = false;
      }
      checkDeclaration(node) {
        if (node != null && this.isObjectProperty(node)) {
          this.checkDeclaration(node.value);
        } else {
          super.checkDeclaration(node);
        }
      }
      getObjectOrClassMethodParams(method) {
        return method.value.params;
      }
      isValidDirective(stmt) {
        return stmt.type === "ExpressionStatement" && stmt.expression.type === "Literal" && typeof stmt.expression.value === "string" && !stmt.expression.extra?.parenthesized;
      }
      parseBlockBody(node, allowDirectives, topLevel, end) {
        const hasStrictModeDirective = super.parseBlockBody(node, allowDirectives, topLevel, end);
        const directiveStatements = node.directives.map((d) => this.directiveToStmt(d));
        node.body = directiveStatements.concat(node.body);
        delete node.directives;
        return hasStrictModeDirective;
      }
      parsePrivateName() {
        const node = super.parsePrivateName();
        return this.convertPrivateNameToPrivateIdentifier(node);
      }
      convertPrivateNameToPrivateIdentifier(node) {
        const name = super.getPrivateNameSV(node);
        delete node.id;
        node.name = name;
        return this.castNodeTo(node, "PrivateIdentifier");
      }
      isPrivateName(node) {
        return node.type === "PrivateIdentifier";
      }
      getPrivateNameSV(node) {
        return node.name;
      }
      parseLiteral(value, type) {
        const node = super.parseLiteral(value, type);
        node.raw = node.extra.raw;
        delete node.extra;
        return node;
      }
      parseFunctionBody(node, allowExpression, isMethod = false) {
        super.parseFunctionBody(node, allowExpression, isMethod);
        node.expression = node.body.type !== "BlockStatement";
      }
      parseMethod(node, isGenerator, isAsync, isConstructor, allowDirectSuper, type, inClassScope = false) {
        let funcNode = this.startNode();
        funcNode.kind = node.kind;
        funcNode = super.parseMethod(funcNode, isGenerator, isAsync, isConstructor, allowDirectSuper, type, inClassScope);
        delete funcNode.kind;
        const {
          typeParameters
        } = node;
        if (typeParameters) {
          delete node.typeParameters;
          funcNode.typeParameters = typeParameters;
          this.resetStartLocationFromNode(funcNode, typeParameters);
        }
        const valueNode = this.castNodeTo(funcNode, this.hasPlugin("typescript") && !funcNode.body ? "TSEmptyBodyFunctionExpression" : "FunctionExpression");
        node.value = valueNode;
        if (type === "ClassPrivateMethod") {
          node.computed = false;
        }
        if (this.hasPlugin("typescript")) {
          if (node.abstract) {
            delete node.abstract;
            return this.finishNode(node, "TSAbstractMethodDefinition");
          }
        }
        if (type === "ObjectMethod") {
          if (node.kind === "method") {
            node.kind = "init";
          }
          node.shorthand = false;
          return this.finishNode(node, "Property");
        } else {
          return this.finishNode(node, "MethodDefinition");
        }
      }
      nameIsConstructor(key) {
        if (key.type === "Literal") return key.value === "constructor";
        return super.nameIsConstructor(key);
      }
      parseClassProperty(...args) {
        const propertyNode = super.parseClassProperty(...args);
        if (propertyNode.abstract && this.hasPlugin("typescript")) {
          delete propertyNode.abstract;
          this.castNodeTo(propertyNode, "TSAbstractPropertyDefinition");
        } else {
          this.castNodeTo(propertyNode, "PropertyDefinition");
        }
        return propertyNode;
      }
      parseClassPrivateProperty(...args) {
        const propertyNode = super.parseClassPrivateProperty(...args);
        if (propertyNode.abstract && this.hasPlugin("typescript")) {
          this.castNodeTo(propertyNode, "TSAbstractPropertyDefinition");
        } else {
          this.castNodeTo(propertyNode, "PropertyDefinition");
        }
        propertyNode.computed = false;
        return propertyNode;
      }
      parseClassAccessorProperty(node) {
        const accessorPropertyNode = super.parseClassAccessorProperty(node);
        if (accessorPropertyNode.abstract && this.hasPlugin("typescript")) {
          delete accessorPropertyNode.abstract;
          this.castNodeTo(accessorPropertyNode, "TSAbstractAccessorProperty");
        } else {
          this.castNodeTo(accessorPropertyNode, "AccessorProperty");
        }
        return accessorPropertyNode;
      }
      parseObjectProperty(prop, startLoc, isPattern, refExpressionErrors) {
        const node = super.parseObjectProperty(prop, startLoc, isPattern, refExpressionErrors);
        if (node) {
          node.kind = "init";
          this.castNodeTo(node, "Property");
        }
        return node;
      }
      finishObjectProperty(node) {
        node.kind = "init";
        return this.finishNode(node, "Property");
      }
      isValidLVal(type, disallowCallExpression, isUnparenthesizedInAssign, binding) {
        return type === "Property" ? "value" : super.isValidLVal(type, disallowCallExpression, isUnparenthesizedInAssign, binding);
      }
      isAssignable(node, isBinding) {
        if (node != null && this.isObjectProperty(node)) {
          return this.isAssignable(node.value, isBinding);
        }
        return super.isAssignable(node, isBinding);
      }
      toAssignable(node, isLHS = false) {
        if (node != null && this.isObjectProperty(node)) {
          const {
            key,
            value
          } = node;
          if (this.isPrivateName(key)) {
            this.classScope.usePrivateName(this.getPrivateNameSV(key), key.start);
          }
          this.toAssignable(value, isLHS);
        } else {
          super.toAssignable(node, isLHS);
        }
      }
      toAssignableObjectExpressionProp(prop, isLast, isLHS) {
        if (prop.type === "Property" && (prop.kind === "get" || prop.kind === "set")) {
          this.raise(Errors.PatternHasAccessor, prop.key);
        } else if (prop.type === "Property" && prop.method) {
          this.raise(Errors.PatternHasMethod, prop.key);
        } else {
          super.toAssignableObjectExpressionProp(prop, isLast, isLHS);
        }
      }
      finishCallExpression(unfinished, optional) {
        const node = super.finishCallExpression(unfinished, optional);
        if (node.callee.type === "Import") {
          this.castNodeTo(node, "ImportExpression");
          node.source = node.arguments[0];
          node.options = node.arguments[1] ?? null;
          delete node.arguments;
          delete node.callee;
        } else if (node.type === "OptionalCallExpression") {
          this.castNodeTo(node, "CallExpression");
        } else {
          node.optional = false;
        }
        return node;
      }
      parseExport(unfinished, decorators) {
        const exportStartLoc = this.state.lastTokStartLoc;
        const node = super.parseExport(unfinished, decorators);
        switch (node.type) {
          case "ExportAllDeclaration":
            node.exported = null;
            break;
          case "ExportNamedDeclaration":
            if (node.specifiers.length === 1 && node.specifiers[0].type === "ExportNamespaceSpecifier" && !node.specifiers[0].exportsFilter) {
              this.castNodeTo(node, "ExportAllDeclaration");
              node.exported = node.specifiers[0].exported;
              delete node.specifiers;
            }
          case "ExportDefaultDeclaration":
            {
              const {
                declaration
              } = node;
              if (declaration?.type === "ClassDeclaration" && declaration.decorators?.length > 0 && declaration.start === node.start) {
                this.resetStartLocation(node, exportStartLoc);
              }
            }
            break;
        }
        return node;
      }
      stopParseSubscript(base, state) {
        const node = super.stopParseSubscript(base, state);
        if (state.optionalChainMember) {
          return this.estreeParseChainExpression(node, base);
        }
        return node;
      }
      parseMember(base, startLoc, state, computed, optional) {
        const node = super.parseMember(base, startLoc, state, computed, optional);
        if (node.type === "OptionalMemberExpression") {
          this.castNodeTo(node, "MemberExpression");
        } else {
          node.optional = false;
        }
        return node;
      }
      isOptionalMemberExpression(node) {
        if (node.type === "ChainExpression") {
          return node.expression.type === "MemberExpression";
        }
        return super.isOptionalMemberExpression(node);
      }
      hasPropertyAsPrivateName(node) {
        if (node.type === "ChainExpression") {
          node = node.expression;
        }
        return super.hasPropertyAsPrivateName(node);
      }
      isObjectProperty(node) {
        return node.type === "Property" && node.kind === "init" && !node.method;
      }
      isObjectMethod(node) {
        return node.type === "Property" && (node.method || node.kind === "get" || node.kind === "set");
      }
      castNodeTo(node, type) {
        const result = super.castNodeTo(node, type);
        this.fillOptionalPropertiesForTSESLint(result);
        return result;
      }
      cloneIdentifier(node) {
        const cloned = super.cloneIdentifier(node);
        this.fillOptionalPropertiesForTSESLint(cloned);
        return cloned;
      }
      cloneStringLiteral(node) {
        if (node.type === "Literal") {
          return this.cloneEstreeStringLiteral(node);
        }
        return super.cloneStringLiteral(node);
      }
      finishNode(node, type) {
        const result = super.finishNode(node, type);
        this.fillOptionalPropertiesForTSESLint(result);
        return result;
      }
    };
    beforeExpr = true;
    startsExpr = true;
    isLoop = true;
    isAssign = true;
    prefix = true;
    postfix = true;
    ExportedTokenType = class {
      label;
      keyword;
      beforeExpr;
      startsExpr;
      rightAssociative;
      isLoop;
      isAssign;
      prefix;
      postfix;
      binop;
      constructor(label, conf = {}) {
        this.label = label;
        this.keyword = conf.keyword;
        this.beforeExpr = !!conf.beforeExpr;
        this.startsExpr = !!conf.startsExpr;
        this.rightAssociative = !!conf.rightAssociative;
        this.isLoop = !!conf.isLoop;
        this.isAssign = !!conf.isAssign;
        this.prefix = !!conf.prefix;
        this.postfix = !!conf.postfix;
        this.binop = conf.binop != null ? conf.binop : null;
      }
    };
    keywords$1 = /* @__PURE__ */ new Map();
    tokenTypeCounter = -1;
    tokenTypes = [];
    tokenLabels = [];
    tokenBinops = [];
    tokenBeforeExprs = [];
    tokenStartsExprs = [];
    tokenPrefixes = [];
    tt = {
      bracketL: createToken("[", {
        beforeExpr,
        startsExpr
      }),
      bracketR: createToken("]"),
      braceL: createToken("{", {
        beforeExpr,
        startsExpr
      }),
      braceBarL: createToken("{|", {
        beforeExpr,
        startsExpr
      }),
      braceR: createToken("}"),
      braceBarR: createToken("|}"),
      parenL: createToken("(", {
        beforeExpr,
        startsExpr
      }),
      parenR: createToken(")"),
      comma: createToken(",", {
        beforeExpr
      }),
      semi: createToken(";", {
        beforeExpr
      }),
      colon: createToken(":", {
        beforeExpr
      }),
      doubleColon: createToken("::", {
        beforeExpr
      }),
      dot: createToken("."),
      question: createToken("?", {
        beforeExpr
      }),
      questionDot: createToken("?."),
      arrow: createToken("=>", {
        beforeExpr
      }),
      template: createToken("template"),
      ellipsis: createToken("...", {
        beforeExpr
      }),
      backQuote: createToken("`", {
        startsExpr
      }),
      dollarBraceL: createToken("${", {
        beforeExpr,
        startsExpr
      }),
      templateTail: createToken("...`", {
        startsExpr
      }),
      templateNonTail: createToken("...${", {
        beforeExpr,
        startsExpr
      }),
      at: createToken("@"),
      hash: createToken("#", {
        startsExpr
      }),
      interpreterDirective: createToken("#!..."),
      eq: createToken("=", {
        beforeExpr,
        isAssign
      }),
      assign: createToken("_=", {
        beforeExpr,
        isAssign
      }),
      slashAssign: createToken("_=", {
        beforeExpr,
        isAssign
      }),
      xorAssign: createToken("_=", {
        beforeExpr,
        isAssign
      }),
      moduloAssign: createToken("_=", {
        beforeExpr,
        isAssign
      }),
      incDec: createToken("++/--", {
        prefix,
        postfix,
        startsExpr
      }),
      bang: createToken("!", {
        beforeExpr,
        prefix,
        startsExpr
      }),
      tilde: createToken("~", {
        beforeExpr,
        prefix,
        startsExpr
      }),
      doubleCaret: createToken("^^", {
        startsExpr
      }),
      doubleAt: createToken("@@", {
        startsExpr
      }),
      pipeline: createBinop("|>", 0),
      nullishCoalescing: createBinop("??", 1),
      logicalOR: createBinop("||", 1),
      logicalAND: createBinop("&&", 2),
      bitwiseOR: createBinop("|", 3),
      bitwiseXOR: createBinop("^", 4),
      bitwiseAND: createBinop("&", 5),
      equality: createBinop("==/!=/===/!==", 6),
      lt: createBinop("</>/<=/>=", 7),
      gt: createBinop("</>/<=/>=", 7),
      relational: createBinop("</>/<=/>=", 7),
      bitShift: createBinop("<</>>/>>>", 8),
      bitShiftL: createBinop("<</>>/>>>", 8),
      bitShiftR: createBinop("<</>>/>>>", 8),
      plusMin: createToken("+/-", {
        beforeExpr,
        binop: 9,
        prefix,
        startsExpr
      }),
      modulo: createToken("%", {
        binop: 10,
        startsExpr
      }),
      star: createToken("*", {
        binop: 10
      }),
      slash: createBinop("/", 10),
      exponent: createToken("**", {
        beforeExpr,
        binop: 11,
        rightAssociative: true
      }),
      _in: createKeyword("in", {
        beforeExpr,
        binop: 7
      }),
      _instanceof: createKeyword("instanceof", {
        beforeExpr,
        binop: 7
      }),
      _break: createKeyword("break"),
      _case: createKeyword("case", {
        beforeExpr
      }),
      _catch: createKeyword("catch"),
      _continue: createKeyword("continue"),
      _debugger: createKeyword("debugger"),
      _default: createKeyword("default", {
        beforeExpr
      }),
      _else: createKeyword("else", {
        beforeExpr
      }),
      _finally: createKeyword("finally"),
      _function: createKeyword("function", {
        startsExpr
      }),
      _if: createKeyword("if"),
      _return: createKeyword("return", {
        beforeExpr
      }),
      _switch: createKeyword("switch"),
      _throw: createKeyword("throw", {
        beforeExpr,
        prefix,
        startsExpr
      }),
      _try: createKeyword("try"),
      _var: createKeyword("var"),
      _const: createKeyword("const"),
      _with: createKeyword("with"),
      _new: createKeyword("new", {
        beforeExpr,
        startsExpr
      }),
      _this: createKeyword("this", {
        startsExpr
      }),
      _super: createKeyword("super", {
        startsExpr
      }),
      _class: createKeyword("class", {
        startsExpr
      }),
      _extends: createKeyword("extends", {
        beforeExpr
      }),
      _export: createKeyword("export"),
      _import: createKeyword("import", {
        startsExpr
      }),
      _null: createKeyword("null", {
        startsExpr
      }),
      _true: createKeyword("true", {
        startsExpr
      }),
      _false: createKeyword("false", {
        startsExpr
      }),
      _typeof: createKeyword("typeof", {
        beforeExpr,
        prefix,
        startsExpr
      }),
      _void: createKeyword("void", {
        beforeExpr,
        prefix,
        startsExpr
      }),
      _delete: createKeyword("delete", {
        beforeExpr,
        prefix,
        startsExpr
      }),
      _do: createKeyword("do", {
        isLoop,
        beforeExpr
      }),
      _for: createKeyword("for", {
        isLoop
      }),
      _while: createKeyword("while", {
        isLoop
      }),
      _arguments: createKeywordLike("arguments", {
        startsExpr
      }),
      _as: createKeywordLike("as", {
        startsExpr
      }),
      _assert: createKeywordLike("assert", {
        startsExpr
      }),
      _async: createKeywordLike("async", {
        startsExpr
      }),
      _await: createKeywordLike("await", {
        startsExpr
      }),
      _defer: createKeywordLike("defer", {
        startsExpr
      }),
      _from: createKeywordLike("from", {
        startsExpr
      }),
      _get: createKeywordLike("get", {
        startsExpr
      }),
      _let: createKeywordLike("let", {
        startsExpr
      }),
      _meta: createKeywordLike("meta", {
        startsExpr
      }),
      _of: createKeywordLike("of", {
        startsExpr
      }),
      _sent: createKeywordLike("sent", {
        startsExpr
      }),
      _set: createKeywordLike("set", {
        startsExpr
      }),
      _source: createKeywordLike("source", {
        startsExpr
      }),
      _static: createKeywordLike("static", {
        startsExpr
      }),
      _struct: createKeywordLike("struct", {
        startsExpr
      }),
      _sync: createKeywordLike("sync", {
        startsExpr
      }),
      _using: createKeywordLike("using", {
        startsExpr
      }),
      _yield: createKeywordLike("yield", {
        startsExpr
      }),
      _asserts: createKeywordLike("asserts", {
        startsExpr
      }),
      _checks: createKeywordLike("checks", {
        startsExpr
      }),
      _exports: createKeywordLike("exports", {
        startsExpr
      }),
      _global: createKeywordLike("global", {
        startsExpr
      }),
      _implements: createKeywordLike("implements", {
        startsExpr
      }),
      _intrinsic: createKeywordLike("intrinsic", {
        startsExpr
      }),
      _infer: createKeywordLike("infer", {
        startsExpr
      }),
      _is: createKeywordLike("is", {
        startsExpr
      }),
      _mixins: createKeywordLike("mixins", {
        startsExpr
      }),
      _proto: createKeywordLike("proto", {
        startsExpr
      }),
      _require: createKeywordLike("require", {
        startsExpr
      }),
      _satisfies: createKeywordLike("satisfies", {
        startsExpr
      }),
      _keyof: createKeywordLike("keyof", {
        startsExpr
      }),
      _readonly: createKeywordLike("readonly", {
        startsExpr
      }),
      _unique: createKeywordLike("unique", {
        startsExpr
      }),
      _abstract: createKeywordLike("abstract", {
        startsExpr
      }),
      _declare: createKeywordLike("declare", {
        startsExpr
      }),
      _enum: createKeywordLike("enum", {
        startsExpr
      }),
      _module: createKeywordLike("module", {
        startsExpr
      }),
      _namespace: createKeywordLike("namespace", {
        startsExpr
      }),
      _interface: createKeywordLike("interface", {
        startsExpr
      }),
      _type: createKeywordLike("type", {
        startsExpr
      }),
      _opaque: createKeywordLike("opaque", {
        startsExpr
      }),
      name: createToken("name", {
        startsExpr
      }),
      placeholder: createToken("%%", {
        startsExpr
      }),
      string: createToken("string", {
        startsExpr
      }),
      num: createToken("num", {
        startsExpr
      }),
      bigint: createToken("bigint", {
        startsExpr
      }),
      regexp: createToken("regexp", {
        startsExpr
      }),
      privateName: createToken("#name", {
        startsExpr
      }),
      eof: createToken("eof"),
      jsxName: createToken("jsxName"),
      jsxText: createToken("jsxText", {
        beforeExpr
      }),
      jsxTagStart: createToken("jsxTagStart", {
        startsExpr
      }),
      jsxTagEnd: createToken("jsxTagEnd")
    };
    TokContext = class {
      constructor(token, preserveSpace) {
        this.token = token;
        this.preserveSpace = !!preserveSpace;
      }
      token;
      preserveSpace;
    };
    types = {
      brace: new TokContext("{"),
      j_oTag: new TokContext("<tag"),
      j_cTag: new TokContext("</tag"),
      j_expr: new TokContext("<tag>...</tag>", true)
    };
    bmpIdentifierStart = /[\p{ID_Start}\u0558\u058b\u058c\u088f\u0c5c\u0cdc\u208f\u209d-\u209f\ua7ce\ua7cf\ua7d2\ua7d4\ua7dd\ua7e2\ua7f1\uab6c\uab6d]/u;
    bmpIdentifier = /[\p{ID_Continue}\u0558\u058b\u058c\u088f\u0c5c\u0cdc\u208f\u209d-\u209f\ua7ce\ua7cf\ua7d2\ua7d4\ua7dd\ua7e2\ua7f1\uab6c\uab6d\u05c8\u05c9\u0b53\u0b54\u1acf-\u1af0]/u;
    supplementaryIdentifierStartCodes = [1979, 4, 385, 25, 1388, 2, 18, 21, 3100, 0, 678, 43, 22, 0, 1662, 0, 6, 10, 209, 310, 18458, 24, 3, 24, 287, 4, 6146, 7, 1239, 4, 47, 23, 96, 114, 14, 913, 15, 50, 8017, 5, 64, 0, 9534, 0, 2169, 5, 7, 86, 15, 6, 55, 50, 1729, 30, 2, 2, 2, 1, 2, 6, 3, 4, 10, 1, 53307, 5, 223, 0, 5764, 11, 21763, 4297, 39815, 11327];
    supplementaryIdentifierCodes = [3787, 4, 33, 11, 3173, 7, 633, 9, 7, 0, 45879, 1, 296, 2, 9, 1, 3, 0, 33, 1, 5218, 0, 3, 0, 8, 1, 6, 0];
    reservedWords = {
      keyword: ["break", "case", "catch", "continue", "debugger", "default", "do", "else", "finally", "for", "function", "if", "return", "switch", "throw", "try", "var", "const", "while", "with", "new", "this", "super", "class", "extends", "export", "import", "null", "true", "false", "in", "instanceof", "typeof", "void", "delete"],
      strict: ["implements", "interface", "let", "package", "private", "protected", "public", "static", "yield"],
      strictBind: ["eval", "arguments"]
    };
    keywords = new Set(reservedWords.keyword);
    reservedWordsStrictSet = new Set(reservedWords.strict);
    reservedWordsStrictBindSet = new Set(reservedWords.strictBind);
    reservedWordLikeSet = /* @__PURE__ */ new Set(["break", "case", "catch", "continue", "debugger", "default", "do", "else", "finally", "for", "function", "if", "return", "switch", "throw", "try", "var", "const", "while", "with", "new", "this", "super", "class", "extends", "export", "import", "null", "true", "false", "in", "instanceof", "typeof", "void", "delete", "implements", "interface", "let", "package", "private", "protected", "public", "static", "yield", "eval", "arguments", "enum", "await"]);
    Scope = class {
      flags = 0;
      names = /* @__PURE__ */ new Map();
      firstLexicalName = "";
      constructor(flags) {
        this.flags = flags;
      }
    };
    ScopeHandler = class {
      parser;
      scopeStack = [];
      inModule;
      undefinedExports = /* @__PURE__ */ new Map();
      constructor(parser, inModule) {
        this.parser = parser;
        this.inModule = inModule;
      }
      get inTopLevel() {
        return (this.currentScope().flags & 1) > 0;
      }
      get inFunction() {
        return (this.currentVarScopeFlags() & 2) > 0;
      }
      get allowSuper() {
        return (this.currentThisScopeFlags() & 16) > 0;
      }
      get allowDirectSuper() {
        return (this.currentThisScopeFlags() & 32) > 0;
      }
      get allowNewTarget() {
        return (this.currentThisScopeFlags() & 512) > 0;
      }
      get inClass() {
        return (this.currentThisScopeFlags() & 64) > 0;
      }
      get inClassAndNotInNonArrowFunction() {
        const flags = this.currentThisScopeFlags();
        return (flags & 64) > 0 && (flags & 2) === 0;
      }
      get inStaticBlock() {
        for (let i = this.scopeStack.length - 1; ; i--) {
          const {
            flags
          } = this.scopeStack[i];
          if (flags & 128) {
            return true;
          }
          if (flags & (3715 | 64)) {
            return false;
          }
        }
      }
      get inNonArrowFunction() {
        return (this.currentThisScopeFlags() & 2) > 0;
      }
      get inBareCaseStatement() {
        return (this.currentScope().flags & 256) > 0;
      }
      get treatFunctionsAsVar() {
        return this.treatFunctionsAsVarInScope(this.currentScope());
      }
      createScope(flags) {
        return new Scope(flags);
      }
      enter(flags) {
        this.scopeStack.push(this.createScope(flags));
      }
      exit() {
        const scope = this.scopeStack.pop();
        return scope.flags;
      }
      treatFunctionsAsVarInScope(scope) {
        return !!(scope.flags & (2 | 128) || !this.parser.inModule && scope.flags & 1);
      }
      declareName(name, bindingType, loc) {
        let scope = this.currentScope();
        if (bindingType & 8 || bindingType & 16) {
          this.checkRedeclarationInScope(scope, name, bindingType, loc);
          let type = scope.names.get(name) || 0;
          if (bindingType & 16) {
            type = type | 4;
          } else {
            if (!scope.firstLexicalName) {
              scope.firstLexicalName = name;
            }
            type = type | 2;
          }
          scope.names.set(name, type);
          if (bindingType & 8) {
            this.maybeExportDefined(scope, name);
          }
        } else if (bindingType & 4) {
          for (let i = this.scopeStack.length - 1; i >= 0; --i) {
            scope = this.scopeStack[i];
            this.checkRedeclarationInScope(scope, name, bindingType, loc);
            scope.names.set(name, (scope.names.get(name) || 0) | 1);
            this.maybeExportDefined(scope, name);
            if (scope.flags & 3715) break;
          }
        }
        if (this.parser.inModule && scope.flags & 1) {
          this.undefinedExports.delete(name);
        }
      }
      maybeExportDefined(scope, name) {
        if (this.parser.inModule && scope.flags & 1) {
          this.undefinedExports.delete(name);
        }
      }
      checkRedeclarationInScope(scope, name, bindingType, loc) {
        if (this.isRedeclaredInScope(scope, name, bindingType)) {
          this.parser.raise(Errors.VarRedeclaration, loc, {
            identifierName: name
          });
        }
      }
      isRedeclaredInScope(scope, name, bindingType) {
        if (!(bindingType & 1)) return false;
        if (bindingType & 8) {
          return scope.names.has(name);
        }
        const type = scope.names.get(name) || 0;
        if (bindingType & 16) {
          return (type & 2) > 0 || !this.treatFunctionsAsVarInScope(scope) && (type & 1) > 0;
        }
        return (type & 2) > 0 && !(scope.flags & 8 && scope.firstLexicalName === name) || !this.treatFunctionsAsVarInScope(scope) && (type & 4) > 0;
      }
      checkLocalExport(id) {
        const {
          name
        } = id;
        const topLevelScope = this.scopeStack[0];
        if (!topLevelScope.names.has(name)) {
          this.undefinedExports.set(name, id.start);
        }
      }
      currentScope() {
        return this.scopeStack[this.scopeStack.length - 1];
      }
      currentVarScopeFlags() {
        for (let i = this.scopeStack.length - 1; ; i--) {
          const {
            flags
          } = this.scopeStack[i];
          if (flags & 3715) {
            return flags;
          }
        }
      }
      currentThisScopeFlags() {
        for (let i = this.scopeStack.length - 1; ; i--) {
          const {
            flags
          } = this.scopeStack[i];
          if (flags & (3715 | 64) && !(flags & 4)) {
            return flags;
          }
        }
      }
    };
    FlowScope = class extends Scope {
      declareFunctions = /* @__PURE__ */ new Set();
    };
    FlowScopeHandler = class extends ScopeHandler {
      createScope(flags) {
        return new FlowScope(flags);
      }
      declareName(name, bindingType, loc) {
        const scope = this.currentScope();
        if (bindingType & 2048) {
          this.checkRedeclarationInScope(scope, name, bindingType, loc);
          this.maybeExportDefined(scope, name);
          scope.declareFunctions.add(name);
          return;
        }
        super.declareName(name, bindingType, loc);
      }
      isRedeclaredInScope(scope, name, bindingType) {
        if (super.isRedeclaredInScope(scope, name, bindingType)) return true;
        if (bindingType & 2048 && !scope.declareFunctions.has(name)) {
          const type = scope.names.get(name);
          return (type & 4) > 0 || (type & 2) > 0;
        }
        return false;
      }
      checkLocalExport(id) {
        if (!this.scopeStack[0].declareFunctions.has(id.name)) {
          super.checkLocalExport(id);
        }
      }
    };
    reservedTypes = /* @__PURE__ */ new Set(["_", "any", "bool", "boolean", "empty", "extends", "false", "interface", "mixed", "null", "number", "static", "string", "true", "typeof", "void"]);
    FlowErrorTemplates = {
      AmbiguousConditionalArrow: "Ambiguous expression: wrap the arrow functions in parentheses to disambiguate.",
      AmbiguousDeclareModuleKind: "Found both `declare module.exports` and `declare export` in the same module. Modules can only have 1 since they are either an ES module or they are a CommonJS module.",
      AssignReservedType: ({
        reservedType
      }) => `Cannot overwrite reserved type ${reservedType}.`,
      DeclareClassElement: "The `declare` modifier can only appear on class fields.",
      DeclareClassFieldInitializer: "Initializers are not allowed in fields with the `declare` modifier.",
      DuplicateDeclareModuleExports: "Duplicate `declare module.exports` statement.",
      EnumBooleanMemberNotInitialized: ({
        memberName,
        enumName
      }) => `Boolean enum members need to be initialized. Use either \`${memberName} = true,\` or \`${memberName} = false,\` in enum \`${enumName}\`.`,
      EnumDuplicateMemberName: ({
        memberName,
        enumName
      }) => `Enum member names need to be unique, but the name \`${memberName}\` has already been used before in enum \`${enumName}\`.`,
      EnumInconsistentMemberValues: ({
        enumName
      }) => `Enum \`${enumName}\` has inconsistent member initializers. Either use no initializers, or consistently use literals (either booleans, numbers, or strings) for all member initializers.`,
      EnumInvalidExplicitType: ({
        invalidEnumType,
        enumName
      }) => `Enum type \`${invalidEnumType}\` is not valid. Use one of \`boolean\`, \`number\`, \`string\`, or \`symbol\` in enum \`${enumName}\`.`,
      EnumInvalidExplicitTypeUnknownSupplied: ({
        enumName
      }) => `Supplied enum type is not valid. Use one of \`boolean\`, \`number\`, \`string\`, or \`symbol\` in enum \`${enumName}\`.`,
      EnumInvalidMemberInitializerPrimaryType: ({
        enumName,
        memberName,
        explicitType
      }) => `Enum \`${enumName}\` has type \`${explicitType}\`, so the initializer of \`${memberName}\` needs to be a ${explicitType} literal.`,
      EnumInvalidMemberInitializerSymbolType: ({
        enumName,
        memberName
      }) => `Symbol enum members cannot be initialized. Use \`${memberName},\` in enum \`${enumName}\`.`,
      EnumInvalidMemberInitializerUnknownType: ({
        enumName,
        memberName
      }) => `The enum member initializer for \`${memberName}\` needs to be a literal (either a boolean, number, or string) in enum \`${enumName}\`.`,
      EnumInvalidMemberName: ({
        enumName,
        memberName,
        suggestion
      }) => `Enum member names cannot start with lowercase 'a' through 'z'. Instead of using \`${memberName}\`, consider using \`${suggestion}\`, in enum \`${enumName}\`.`,
      EnumNumberMemberNotInitialized: ({
        enumName,
        memberName
      }) => `Number enum members need to be initialized, e.g. \`${memberName} = 1\` in enum \`${enumName}\`.`,
      EnumStringMemberInconsistentlyInitialized: ({
        enumName
      }) => `String enum members need to consistently either all use initializers, or use no initializers, in enum \`${enumName}\`.`,
      GetterMayNotHaveThisParam: "A getter cannot have a `this` parameter.",
      ImportTypeShorthandOnlyInPureImport: "The `type` and `typeof` keywords on named imports can only be used on regular `import` statements. It cannot be used with `import type` or `import typeof` statements.",
      InexactInsideExact: "Explicit inexact syntax cannot appear inside an explicit exact object type.",
      InexactInsideNonObject: "Explicit inexact syntax cannot appear in class or interface definitions.",
      InexactVariance: "Explicit inexact syntax cannot have variance.",
      InvalidNonTypeImportInDeclareModule: "Imports within a `declare module` body must always be `import type` or `import typeof`.",
      MissingTypeParamDefault: "Type parameter declaration needs a default, since a preceding type parameter declaration has a default.",
      NestedDeclareModule: "`declare module` cannot be used inside another `declare module`.",
      NestedFlowComment: "Cannot have a flow comment inside another flow comment.",
      PatternIsOptional: {
        message: "A binding pattern parameter cannot be optional in an implementation signature."
      },
      SetterMayNotHaveThisParam: "A setter cannot have a `this` parameter.",
      SpreadVariance: "Spread properties cannot have variance.",
      ThisParamAnnotationRequired: "A type annotation is required for the `this` parameter.",
      ThisParamBannedInConstructor: "Constructors cannot have a `this` parameter; constructors don't bind `this` like other functions.",
      ThisParamMayNotBeOptional: "The `this` parameter cannot be optional.",
      ThisParamMustBeFirst: "The `this` parameter must be the first function parameter.",
      ThisParamNoDefault: "The `this` parameter may not have a default value.",
      TypeBeforeInitializer: "Type annotations must come before default assignments, e.g. instead of `age = 25: number` use `age: number = 25`.",
      TypeCastInPattern: "The type cast expression is expected to be wrapped with parenthesis.",
      UnexpectedExplicitInexactInObject: "Explicit inexact syntax must appear at the end of an inexact object.",
      UnexpectedReservedType: ({
        reservedType
      }) => `Unexpected reserved type ${reservedType}.`,
      UnexpectedReservedUnderscore: "`_` is only allowed as a type argument to call or new.",
      UnexpectedSpaceBetweenModuloChecks: "Spaces between `%` and `checks` are not allowed here.",
      UnexpectedSpreadType: "Spread operator cannot appear in class or interface definitions.",
      UnexpectedSubtractionOperand: 'Unexpected token, expected "number" or "bigint".',
      UnexpectedTokenAfterTypeParameter: "Expected an arrow function after this type parameter declaration.",
      UnexpectedTypeParameterBeforeAsyncArrowFunction: "Type parameters must come after the async keyword, e.g. instead of `<T> async () => {}`, use `async <T>() => {}`.",
      UnsupportedDeclareExportKind: ({
        unsupportedExportKind,
        suggestion
      }) => `\`declare export ${unsupportedExportKind}\` is not supported. Use \`${suggestion}\` instead.`,
      UnsupportedStatementInDeclareModule: "Only declares and type imports are allowed inside declare module.",
      UnterminatedFlowComment: "Unterminated flow-comment."
    };
    FlowErrors = ParseErrorEnum`flow`(FlowErrorTemplates);
    exportSuggestions = {
      const: "declare export var",
      let: "declare export var",
      type: "export type",
      interface: "export interface"
    };
    FLOW_PRAGMA_REGEX = /\*?\s*@((?:no)?flow)\b/;
    flow = (superClass) => class FlowParserMixin extends superClass {
      flowPragma = void 0;
      getScopeHandler() {
        return FlowScopeHandler;
      }
      shouldParseTypes() {
        return this.getPluginOption("flow", "all") || this.flowPragma === "flow";
      }
      finishToken(type, val) {
        if (type !== 133 && type !== 9 && type !== 24) {
          if (this.flowPragma === void 0) {
            this.flowPragma = null;
          }
        }
        super.finishToken(type, val);
      }
      addComment(comment) {
        if (this.flowPragma === void 0) {
          const matches = FLOW_PRAGMA_REGEX.exec(comment.value);
          if (!matches) ;
          else if (matches[1] === "flow") {
            this.flowPragma = "flow";
          } else if (matches[1] === "noflow") {
            this.flowPragma = "noflow";
          } else {
            throw new Error("Unexpected flow pragma");
          }
        }
        super.addComment(comment);
      }
      flowParseTypeInitialiser(tok) {
        const oldInType = this.state.inType;
        this.state.inType = true;
        this.expect(tok || 10);
        const type = this.flowParseType();
        this.state.inType = oldInType;
        return type;
      }
      flowParsePredicate() {
        const node = this.startNode();
        const moduloLoc = this.state.startLoc;
        this.next();
        this.expectContextual(109);
        if (this.state.lastTokStartLoc.index > moduloLoc.index + 1) {
          this.raise(FlowErrors.UnexpectedSpaceBetweenModuloChecks, moduloLoc);
        }
        if (this.eat(6)) {
          node.value = super.parseExpression();
          this.expect(7);
          return this.finishNode(node, "DeclaredPredicate");
        } else {
          return this.finishNode(node, "InferredPredicate");
        }
      }
      flowParseTypeAndPredicateInitialiser(allowLonePredicate) {
        const oldInType = this.state.inType;
        this.state.inType = true;
        this.expect(10);
        let type = null;
        let predicate = null;
        if (allowLonePredicate && this.match(50)) {
          this.state.inType = oldInType;
          predicate = this.flowParsePredicate();
        } else {
          type = this.flowParseType();
          this.state.inType = oldInType;
          if (this.match(50)) {
            predicate = this.flowParsePredicate();
          }
        }
        return [type, predicate];
      }
      flowParseDeclareClass(node) {
        this.next();
        this.flowParseInterfaceish(node, true);
        return this.finishNode(node, "DeclareClass");
      }
      flowParseDeclareFunction(node) {
        this.next();
        const id = node.id = this.parseIdentifier();
        const typeNode = this.startNode();
        const typeContainer = this.startNode();
        if (this.match(43)) {
          typeNode.typeParameters = this.flowParseTypeParameterDeclaration();
        } else {
          typeNode.typeParameters = null;
        }
        this.expect(6);
        const tmp = this.flowParseFunctionTypeParams();
        typeNode.params = tmp.params;
        typeNode.rest = tmp.rest;
        typeNode.this = tmp._this;
        this.expect(7);
        [typeNode.returnType, node.predicate] = this.flowParseTypeAndPredicateInitialiser(false);
        typeContainer.typeAnnotation = this.finishNode(typeNode, "FunctionTypeAnnotation");
        id.typeAnnotation = this.finishNode(typeContainer, "TypeAnnotation");
        this.resetEndLocation(id);
        this.semicolon();
        this.scope.declareName(node.id.name, 2048, node.id.start);
        return this.finishNode(node, "DeclareFunction");
      }
      flowParseDeclare(node, insideModule) {
        if (this.match(76)) {
          return this.flowParseDeclareClass(node);
        } else if (this.match(64)) {
          return this.flowParseDeclareFunction(node);
        } else if (this.match(70)) {
          return this.flowParseDeclareVariable(node);
        } else if (this.eatContextual(126)) {
          if (this.match(12)) {
            return this.flowParseDeclareModuleExports(node);
          } else {
            if (insideModule) {
              this.raise(FlowErrors.NestedDeclareModule, this.state.lastTokStartLoc);
            }
            return this.flowParseDeclareModule(node);
          }
        } else if (this.isContextual(129)) {
          return this.flowParseDeclareTypeAlias(node);
        } else if (this.isContextual(130)) {
          return this.flowParseDeclareOpaqueType(node);
        } else if (this.isContextual(128)) {
          return this.flowParseDeclareInterface(node);
        } else if (this.match(78)) {
          return this.flowParseDeclareExportDeclaration(node, insideModule);
        }
        throw this.unexpected();
      }
      flowParseDeclareVariable(node) {
        this.next();
        node.id = this.flowParseTypeAnnotatableIdentifier();
        this.scope.declareName(node.id.name, 5, node.id.start);
        this.semicolon();
        return this.finishNode(node, "DeclareVariable");
      }
      flowParseDeclareModule(node) {
        this.scope.enter(0);
        if (this.match(133)) {
          node.id = super.parseExprAtom();
        } else {
          node.id = this.parseIdentifier();
        }
        const bodyNode = this.startNode();
        const body = bodyNode.body = [];
        this.expect(2);
        while (!this.match(4)) {
          const bodyNode2 = this.startNode();
          if (this.match(79)) {
            this.next();
            if (!this.isContextual(129) && !this.match(83)) {
              this.raise(FlowErrors.InvalidNonTypeImportInDeclareModule, this.state.lastTokStartLoc);
            }
            body.push(super.parseImport(bodyNode2));
          } else {
            this.expectContextual(124, FlowErrors.UnsupportedStatementInDeclareModule);
            body.push(this.flowParseDeclare(bodyNode2, true));
          }
        }
        this.scope.exit();
        this.expect(4);
        node.body = this.finishNode(bodyNode, "BlockStatement");
        let kind = null;
        let hasModuleExport = false;
        body.forEach((bodyElement) => {
          if (isEsModuleType(bodyElement)) {
            if (kind === "CommonJS") {
              this.raise(FlowErrors.AmbiguousDeclareModuleKind, bodyElement);
            }
            kind = "ES";
          } else if (bodyElement.type === "DeclareModuleExports") {
            if (hasModuleExport) {
              this.raise(FlowErrors.DuplicateDeclareModuleExports, bodyElement);
            }
            if (kind === "ES") {
              this.raise(FlowErrors.AmbiguousDeclareModuleKind, bodyElement);
            }
            kind = "CommonJS";
            hasModuleExport = true;
          }
        });
        node.kind = kind || "CommonJS";
        return this.finishNode(node, "DeclareModule");
      }
      flowParseDeclareExportDeclaration(node, insideModule) {
        this.expect(78);
        if (this.eat(61)) {
          if (this.match(64) || this.match(76)) {
            node.declaration = this.flowParseDeclare(this.startNode());
          } else {
            node.declaration = this.flowParseType();
            this.semicolon();
          }
          node.default = true;
          return this.finishNode(node, "DeclareExportDeclaration");
        } else {
          if (this.match(71) || this.isLet() || (this.isContextual(129) || this.isContextual(128)) && !insideModule) {
            const label = this.state.value;
            throw this.raise(FlowErrors.UnsupportedDeclareExportKind, this.state.startLoc, {
              unsupportedExportKind: label,
              suggestion: exportSuggestions[label]
            });
          }
          if (this.match(70) || this.match(64) || this.match(76) || this.isContextual(130)) {
            node.declaration = this.flowParseDeclare(this.startNode());
            node.default = false;
            return this.finishNode(node, "DeclareExportDeclaration");
          } else if (this.match(51) || this.match(2) || this.isContextual(128) || this.isContextual(129) || this.isContextual(130)) {
            const result = this.parseExport(node, null);
            if (result.type === "ExportNamedDeclaration") {
              result.default = false;
              delete result.exportKind;
              return this.castNodeTo(result, "DeclareExportDeclaration");
            } else {
              return this.castNodeTo(result, "DeclareExportAllDeclaration");
            }
          }
        }
        throw this.unexpected();
      }
      flowParseDeclareModuleExports(node) {
        this.next();
        this.expectContextual(110);
        node.typeAnnotation = this.flowParseTypeAnnotation();
        this.semicolon();
        return this.finishNode(node, "DeclareModuleExports");
      }
      flowParseDeclareTypeAlias(node) {
        this.next();
        const finished = this.flowParseTypeAlias(node);
        this.castNodeTo(finished, "DeclareTypeAlias");
        return finished;
      }
      flowParseDeclareOpaqueType(node) {
        this.next();
        return this.flowParseOpaqueType(node, true);
      }
      flowParseDeclareInterface(node) {
        this.next();
        this.flowParseInterfaceish(node, false);
        return this.finishNode(node, "DeclareInterface");
      }
      flowParseInterfaceish(node, isClass) {
        node.id = this.flowParseRestrictedIdentifier(!isClass, true);
        this.scope.declareName(node.id.name, isClass ? 17 : 8201, node.id.start);
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterDeclaration();
        } else {
          node.typeParameters = null;
        }
        node.extends = [];
        if (this.eat(77)) {
          do {
            node.extends.push(this.flowParseInterfaceExtends());
          } while (!isClass && this.eat(8));
        }
        if (isClass) {
          const implemented = [];
          const mixins = [];
          if (this.eatContextual(116)) {
            do {
              mixins.push(this.flowParseInterfaceExtends());
            } while (this.eat(8));
          }
          if (this.eatContextual(112)) {
            do {
              implemented.push(this.flowParseClassImplements());
            } while (this.eat(8));
          }
          node.implements = implemented;
          node.mixins = mixins;
        }
        node.body = this.flowParseObjectType({
          allowStatic: isClass,
          allowExact: false,
          allowSpread: false,
          allowProto: isClass,
          allowInexact: false
        });
      }
      flowParseInterfaceExtends() {
        const node = this.startNode();
        node.id = this.flowParseQualifiedTypeIdentifier();
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterInstantiation();
        } else {
          node.typeParameters = null;
        }
        return this.finishNode(node, "InterfaceExtends");
      }
      flowParseInterface(node) {
        this.flowParseInterfaceish(node, false);
        return this.finishNode(node, "InterfaceDeclaration");
      }
      checkNotUnderscore(word) {
        if (word === "_") {
          this.raise(FlowErrors.UnexpectedReservedUnderscore, this.state.startLoc);
        }
      }
      checkReservedType(word, startLoc, declaration) {
        if (!reservedTypes.has(word)) return;
        this.raise(declaration ? FlowErrors.AssignReservedType : FlowErrors.UnexpectedReservedType, startLoc, {
          reservedType: word
        });
      }
      flowParseRestrictedIdentifierName(liberal, declaration) {
        this.checkReservedType(this.state.value, this.state.startLoc, declaration);
        return this.parseIdentifierName(liberal);
      }
      flowParseRestrictedIdentifier(liberal, declaration) {
        const node = this.startNode();
        const name = this.flowParseRestrictedIdentifierName(liberal, declaration);
        return this.createIdentifier(node, name);
      }
      flowParseTypeAlias(node) {
        node.id = this.flowParseRestrictedIdentifier(false, true);
        this.scope.declareName(node.id.name, 8201, node.id.start);
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterDeclaration();
        } else {
          node.typeParameters = null;
        }
        node.right = this.flowParseTypeInitialiser(25);
        this.semicolon();
        return this.finishNode(node, "TypeAlias");
      }
      flowParseOpaqueType(node, declare) {
        this.expectContextual(129);
        node.id = this.flowParseRestrictedIdentifier(true, true);
        this.scope.declareName(node.id.name, 8201, node.id.start);
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterDeclaration();
        } else {
          node.typeParameters = null;
        }
        node.supertype = null;
        if (this.match(10)) {
          node.supertype = this.flowParseTypeInitialiser(10);
        }
        node.impltype = null;
        if (!declare) {
          node.impltype = this.flowParseTypeInitialiser(25);
        }
        this.semicolon();
        return this.finishNode(node, declare ? "DeclareOpaqueType" : "OpaqueType");
      }
      flowParseTypeParameterBound() {
        if (this.match(10) || this.isContextual(77)) {
          const node = this.startNode();
          this.next();
          node.typeAnnotation = this.flowParseType();
          return this.finishNode(node, "TypeAnnotation");
        }
      }
      flowParseTypeParameter(requireDefault = false) {
        const nodeStartLoc = this.state.startLoc;
        const node = this.startNode();
        const variance = this.flowParseVariance();
        node.name = this.flowParseRestrictedIdentifierName();
        node.variance = variance;
        node.bound = this.flowParseTypeParameterBound();
        if (this.match(25)) {
          this.eat(25);
          node.default = this.flowParseType();
        } else {
          if (requireDefault) {
            this.raise(FlowErrors.MissingTypeParamDefault, nodeStartLoc);
          }
        }
        return this.finishNode(node, "TypeParameter");
      }
      flowParseTypeParameterDeclaration() {
        const oldInType = this.state.inType;
        const node = this.startNode();
        node.params = [];
        this.state.inType = true;
        if (this.match(43) || this.match(141)) {
          this.next();
        } else {
          this.unexpected();
        }
        let defaultRequired = false;
        do {
          const typeParameter = this.flowParseTypeParameter(defaultRequired);
          node.params.push(typeParameter);
          if (typeParameter.default) {
            defaultRequired = true;
          }
          if (!this.match(44)) {
            this.expect(8);
          }
        } while (!this.match(44));
        this.expect(44);
        this.state.inType = oldInType;
        return this.finishNode(node, "TypeParameterDeclaration");
      }
      flowInTopLevelContext(cb) {
        if (this.curContext() !== types.brace) {
          const oldContext = this.state.context;
          this.state.context = [oldContext[0]];
          try {
            return cb();
          } finally {
            this.state.context = oldContext;
          }
        } else {
          return cb();
        }
      }
      flowParseTypeParameterInstantiationInExpression() {
        if (this.reScan_lt() !== 43) return;
        return this.flowParseTypeParameterInstantiation();
      }
      flowParseTypeParameterInstantiation() {
        const node = this.startNode();
        const oldInType = this.state.inType;
        this.state.inType = true;
        node.params = [];
        this.flowInTopLevelContext(() => {
          this.expect(43);
          const oldNoAnonFunctionType = this.state.noAnonFunctionType;
          this.state.noAnonFunctionType = false;
          while (!this.match(44)) {
            node.params.push(this.flowParseType());
            if (!this.match(44)) {
              this.expect(8);
            }
          }
          this.state.noAnonFunctionType = oldNoAnonFunctionType;
        });
        this.state.inType = oldInType;
        if (!this.state.inType && this.curContext() === types.brace) {
          this.reScan_lt_gt();
        }
        this.expect(44);
        return this.finishNode(node, "TypeParameterInstantiation");
      }
      flowParseTypeParameterInstantiationCallOrNew() {
        if (this.reScan_lt() !== 43) return null;
        const node = this.startNode();
        const oldInType = this.state.inType;
        node.params = [];
        this.state.inType = true;
        this.expect(43);
        while (!this.match(44)) {
          node.params.push(this.flowParseTypeOrImplicitInstantiation());
          if (!this.match(44)) {
            this.expect(8);
          }
        }
        this.expect(44);
        this.state.inType = oldInType;
        return this.finishNode(node, "TypeParameterInstantiation");
      }
      flowParseInterfaceType() {
        const node = this.startNode();
        this.expectContextual(128);
        node.extends = [];
        if (this.eat(77)) {
          do {
            node.extends.push(this.flowParseInterfaceExtends());
          } while (this.eat(8));
        }
        node.body = this.flowParseObjectType({
          allowStatic: false,
          allowExact: false,
          allowSpread: false,
          allowProto: false,
          allowInexact: false
        });
        return this.finishNode(node, "InterfaceTypeAnnotation");
      }
      flowParseObjectPropertyKey() {
        return this.match(134) || this.match(133) ? super.parseExprAtom() : this.parseIdentifier(true);
      }
      flowParseObjectTypeIndexer(node, isStatic, variance) {
        node.static = isStatic;
        if (this.lookahead().type === 10) {
          node.id = this.parseIdentifier(true);
          node.key = this.flowParseTypeInitialiser();
        } else {
          node.id = null;
          node.key = this.flowParseType();
        }
        this.expect(1);
        node.value = this.flowParseTypeInitialiser();
        node.variance = variance;
        return this.finishNode(node, "ObjectTypeIndexer");
      }
      flowParseObjectTypeInternalSlot(node, isStatic) {
        node.static = isStatic;
        node.id = this.parseIdentifier(true);
        this.expect(1);
        this.expect(1);
        if (this.match(43) || this.match(6)) {
          node.method = true;
          node.optional = false;
          node.value = this.flowParseObjectTypeMethodish(this.startNodeAtNode(node));
        } else {
          node.method = false;
          if (this.eat(13)) {
            node.optional = true;
          }
          node.value = this.flowParseTypeInitialiser();
        }
        return this.finishNode(node, "ObjectTypeInternalSlot");
      }
      flowParseObjectTypeMethodish(node) {
        node.params = [];
        node.rest = null;
        node.typeParameters = null;
        node.this = null;
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterDeclaration();
        }
        this.expect(6);
        if (this.match(74)) {
          node.this = this.flowParseFunctionTypeParam(true);
          node.this.name = null;
          if (!this.match(7)) {
            this.expect(8);
          }
        }
        while (!this.match(7) && !this.match(17)) {
          node.params.push(this.flowParseFunctionTypeParam(false));
          if (!this.match(7)) {
            this.expect(8);
          }
        }
        if (this.eat(17)) {
          node.rest = this.flowParseFunctionTypeParam(false);
        }
        this.expect(7);
        node.returnType = this.flowParseTypeInitialiser();
        return this.finishNode(node, "FunctionTypeAnnotation");
      }
      flowParseObjectTypeCallProperty(node, isStatic) {
        const valueNode = this.startNode();
        node.static = isStatic;
        node.value = this.flowParseObjectTypeMethodish(valueNode);
        return this.finishNode(node, "ObjectTypeCallProperty");
      }
      flowParseObjectType({
        allowStatic,
        allowExact,
        allowSpread,
        allowProto,
        allowInexact
      }) {
        const oldInType = this.state.inType;
        this.state.inType = true;
        const nodeStart = this.startNode();
        nodeStart.callProperties = [];
        nodeStart.properties = [];
        nodeStart.indexers = [];
        nodeStart.internalSlots = [];
        let endDelim;
        let exact;
        let inexact = false;
        if (allowExact && this.match(3)) {
          this.expect(3);
          endDelim = 5;
          exact = true;
        } else {
          this.expect(2);
          endDelim = 4;
          exact = false;
        }
        nodeStart.exact = exact;
        while (!this.match(endDelim)) {
          let isStatic = false;
          let protoStartLoc = null;
          let inexactStartLoc = null;
          const node = this.startNode();
          if (allowProto && this.isContextual(117)) {
            const lookahead = this.lookahead();
            if (lookahead.type !== 10 && lookahead.type !== 13) {
              this.next();
              protoStartLoc = this.state.startLoc;
              allowStatic = false;
            }
          }
          if (allowStatic && this.isContextual(103)) {
            const lookahead = this.lookahead();
            if (lookahead.type !== 10 && lookahead.type !== 13) {
              this.next();
              isStatic = true;
            }
          }
          const variance = this.flowParseVariance();
          if (this.eat(0)) {
            if (protoStartLoc != null) {
              this.unexpected(protoStartLoc);
            }
            if (this.eat(0)) {
              if (variance) {
                this.unexpected(variance.start);
              }
              nodeStart.internalSlots.push(this.flowParseObjectTypeInternalSlot(node, isStatic));
            } else {
              nodeStart.indexers.push(this.flowParseObjectTypeIndexer(node, isStatic, variance));
            }
          } else if (this.match(6) || this.match(43)) {
            if (protoStartLoc != null) {
              this.unexpected(protoStartLoc);
            }
            if (variance) {
              this.unexpected(variance.start);
            }
            nodeStart.callProperties.push(this.flowParseObjectTypeCallProperty(node, isStatic));
          } else {
            let kind = "init";
            if (this.isContextual(96) || this.isContextual(101)) {
              const lookahead = this.lookahead();
              if (tokenIsLiteralPropertyName(lookahead.type)) {
                kind = this.state.value;
                this.next();
              }
            }
            const propOrInexact = this.flowParseObjectTypeProperty(node, isStatic, protoStartLoc, variance, kind, allowSpread, allowInexact ?? !exact);
            if (propOrInexact === null) {
              inexact = true;
              inexactStartLoc = this.state.lastTokStartLoc;
            } else {
              nodeStart.properties.push(propOrInexact);
            }
          }
          this.flowObjectTypeSemicolon();
          if (inexactStartLoc && !this.match(4) && !this.match(5)) {
            this.raise(FlowErrors.UnexpectedExplicitInexactInObject, inexactStartLoc);
          }
        }
        this.expect(endDelim);
        if (allowSpread) {
          nodeStart.inexact = inexact;
        }
        const out = this.finishNode(nodeStart, "ObjectTypeAnnotation");
        this.state.inType = oldInType;
        return out;
      }
      flowParseObjectTypeProperty(node, isStatic, protoStartLoc, variance, kind, allowSpread, allowInexact) {
        if (this.eat(17)) {
          const isInexactToken = this.match(8) || this.match(9) || this.match(4) || this.match(5);
          if (isInexactToken) {
            if (!allowSpread) {
              this.raise(FlowErrors.InexactInsideNonObject, this.state.lastTokStartLoc);
            } else if (!allowInexact) {
              this.raise(FlowErrors.InexactInsideExact, this.state.lastTokStartLoc);
            }
            if (variance) {
              this.raise(FlowErrors.InexactVariance, variance);
            }
            return null;
          }
          if (!allowSpread) {
            this.raise(FlowErrors.UnexpectedSpreadType, this.state.lastTokStartLoc);
          }
          if (protoStartLoc != null) {
            this.unexpected(protoStartLoc);
          }
          if (variance) {
            this.raise(FlowErrors.SpreadVariance, variance);
          }
          node.argument = this.flowParseType();
          return this.finishNode(node, "ObjectTypeSpreadProperty");
        } else {
          node.key = this.flowParseObjectPropertyKey();
          node.static = isStatic;
          node.proto = protoStartLoc != null;
          node.kind = kind;
          let optional = false;
          if (this.match(43) || this.match(6)) {
            node.method = true;
            if (protoStartLoc != null) {
              this.unexpected(protoStartLoc);
            }
            if (variance) {
              this.unexpected(variance.start);
            }
            node.value = this.flowParseObjectTypeMethodish(this.startNodeAtNode(node));
            if (kind === "get" || kind === "set") {
              this.flowCheckGetterSetterParams(node);
            } else if (!isStatic && !allowSpread && node.key.name === "constructor" && node.value.this) {
              this.raise(FlowErrors.ThisParamBannedInConstructor, node.value.this);
            }
          } else {
            if (kind !== "init") this.unexpected();
            node.method = false;
            if (this.eat(13)) {
              optional = true;
            }
            node.value = this.flowParseTypeInitialiser();
            node.variance = variance;
          }
          node.optional = optional;
          return this.finishNode(node, "ObjectTypeProperty");
        }
      }
      flowCheckGetterSetterParams(property) {
        const paramCount = property.kind === "get" ? 0 : 1;
        const value = property.value;
        const length = value.params.length + (value.rest ? 1 : 0);
        if (value.this) {
          this.raise(property.kind === "get" ? FlowErrors.GetterMayNotHaveThisParam : FlowErrors.SetterMayNotHaveThisParam, value.this);
        }
        if (length !== paramCount) {
          this.raise(property.kind === "get" ? Errors.BadGetterArity : Errors.BadSetterArity, property);
        }
        if (property.kind === "set" && value.rest) {
          this.raise(Errors.BadSetterRestParameter, property);
        }
      }
      flowObjectTypeSemicolon() {
        if (!this.eat(9) && !this.eat(8) && !this.match(4) && !this.match(5)) {
          this.unexpected();
        }
      }
      flowParseQualifiedTypeIdentifier(startLoc, id) {
        startLoc ??= this.state.startLoc;
        let node = id || this.flowParseRestrictedIdentifier(true);
        while (this.eat(12)) {
          const node2 = this.startNodeAt(startLoc);
          node2.qualification = node;
          node2.id = this.flowParseRestrictedIdentifier(true);
          node = this.finishNode(node2, "QualifiedTypeIdentifier");
        }
        return node;
      }
      flowParseGenericType(startLoc, id) {
        const node = this.startNodeAt(startLoc);
        node.typeParameters = null;
        node.id = this.flowParseQualifiedTypeIdentifier(startLoc, id);
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterInstantiation();
        }
        return this.finishNode(node, "GenericTypeAnnotation");
      }
      flowParseTypeofType() {
        const node = this.startNode();
        this.expect(83);
        node.argument = this.flowParsePrimaryType();
        return this.finishNode(node, "TypeofTypeAnnotation");
      }
      flowParseTupleType() {
        const node = this.startNode();
        node.types = [];
        this.expect(0);
        while (this.state.pos < this.length && !this.match(1)) {
          node.types.push(this.flowParseType());
          if (this.match(1)) break;
          this.expect(8);
        }
        this.expect(1);
        return this.finishNode(node, "TupleTypeAnnotation");
      }
      flowParseFunctionTypeParam(first) {
        let name = null;
        let optional = false;
        let typeAnnotation;
        const node = this.startNode();
        const lh = this.lookahead();
        const isThis = this.state.type === 74;
        if (lh.type === 10 || lh.type === 13) {
          if (isThis && !first) {
            this.raise(FlowErrors.ThisParamMustBeFirst, node);
          }
          name = this.parseIdentifier(isThis);
          if (this.eat(13)) {
            optional = true;
            if (isThis) {
              this.raise(FlowErrors.ThisParamMayNotBeOptional, node);
            }
          }
          typeAnnotation = this.flowParseTypeInitialiser();
        } else {
          typeAnnotation = this.flowParseType();
        }
        node.name = name;
        node.optional = optional;
        node.typeAnnotation = typeAnnotation;
        return this.finishNode(node, "FunctionTypeParam");
      }
      reinterpretTypeAsFunctionTypeParam(type) {
        const node = this.startNodeAtNode(type);
        node.name = null;
        node.optional = false;
        node.typeAnnotation = type;
        return this.finishNode(node, "FunctionTypeParam");
      }
      flowParseFunctionTypeParams(params = []) {
        let rest = null;
        let _this = null;
        if (this.match(74)) {
          _this = this.flowParseFunctionTypeParam(true);
          _this.name = null;
          if (!this.match(7)) {
            this.expect(8);
          }
        }
        while (!this.match(7) && !this.match(17)) {
          params.push(this.flowParseFunctionTypeParam(false));
          if (!this.match(7)) {
            this.expect(8);
          }
        }
        if (this.eat(17)) {
          rest = this.flowParseFunctionTypeParam(false);
        }
        return {
          params,
          rest,
          _this
        };
      }
      flowIdentToTypeAnnotation(startLoc, node, id) {
        switch (id.name) {
          case "any":
            return this.finishNode(node, "AnyTypeAnnotation");
          case "bool":
          case "boolean":
            return this.finishNode(node, "BooleanTypeAnnotation");
          case "mixed":
            return this.finishNode(node, "MixedTypeAnnotation");
          case "empty":
            return this.finishNode(node, "EmptyTypeAnnotation");
          case "number":
            return this.finishNode(node, "NumberTypeAnnotation");
          case "string":
            return this.finishNode(node, "StringTypeAnnotation");
          case "symbol":
            return this.finishNode(node, "SymbolTypeAnnotation");
          default:
            this.checkNotUnderscore(id.name);
            return this.flowParseGenericType(startLoc, id);
        }
      }
      flowParsePrimaryType() {
        const startLoc = this.state.startLoc;
        const node = this.startNode();
        let tmp;
        let type;
        let isGroupedType = false;
        const oldNoAnonFunctionType = this.state.noAnonFunctionType;
        switch (this.state.type) {
          case 2:
            return this.flowParseObjectType({
              allowStatic: false,
              allowExact: false,
              allowSpread: true,
              allowProto: false,
              allowInexact: true
            });
          case 3:
            return this.flowParseObjectType({
              allowStatic: false,
              allowExact: true,
              allowSpread: true,
              allowProto: false,
              allowInexact: false
            });
          case 0:
            this.state.noAnonFunctionType = false;
            type = this.flowParseTupleType();
            this.state.noAnonFunctionType = oldNoAnonFunctionType;
            return type;
          case 43: {
            const node2 = this.startNode();
            node2.typeParameters = this.flowParseTypeParameterDeclaration();
            this.expect(6);
            tmp = this.flowParseFunctionTypeParams();
            node2.params = tmp.params;
            node2.rest = tmp.rest;
            node2.this = tmp._this;
            this.expect(7);
            this.expect(15);
            node2.returnType = this.flowParseType();
            return this.finishNode(node2, "FunctionTypeAnnotation");
          }
          case 6: {
            const node2 = this.startNode();
            this.next();
            if (!this.match(7) && !this.match(17)) {
              if (tokenIsIdentifier(this.state.type) || this.match(74)) {
                const token = this.lookahead().type;
                isGroupedType = token !== 13 && token !== 10;
              } else {
                isGroupedType = true;
              }
            }
            if (isGroupedType) {
              this.state.noAnonFunctionType = false;
              type = this.flowParseType();
              this.state.noAnonFunctionType = oldNoAnonFunctionType;
              if (this.state.noAnonFunctionType || !(this.match(8) || this.match(7) && this.lookahead().type === 15)) {
                this.expect(7);
                return type;
              } else {
                this.eat(8);
              }
            }
            if (type) {
              tmp = this.flowParseFunctionTypeParams([this.reinterpretTypeAsFunctionTypeParam(type)]);
            } else {
              tmp = this.flowParseFunctionTypeParams();
            }
            node2.params = tmp.params;
            node2.rest = tmp.rest;
            node2.this = tmp._this;
            this.expect(7);
            this.expect(15);
            node2.returnType = this.flowParseType();
            node2.typeParameters = null;
            return this.finishNode(node2, "FunctionTypeAnnotation");
          }
          case 133:
            return this.parseLiteral(this.state.value, "StringLiteralTypeAnnotation");
          case 81:
          case 82:
            node.value = this.match(81);
            this.next();
            return this.finishNode(node, "BooleanLiteralTypeAnnotation");
          case 49:
            if (this.state.value === "-") {
              this.next();
              if (this.match(134)) {
                return this.parseLiteralAtNode(-this.state.value, "NumberLiteralTypeAnnotation", node);
              }
              if (this.match(135)) {
                return this.parseLiteralAtNode(-this.state.value, "BigIntLiteralTypeAnnotation", node);
              }
              throw this.raise(FlowErrors.UnexpectedSubtractionOperand, this.state.startLoc);
            }
            throw this.unexpected();
          case 134:
            return this.parseLiteral(this.state.value, "NumberLiteralTypeAnnotation");
          case 135:
            return this.parseLiteral(this.state.value, "BigIntLiteralTypeAnnotation");
          case 84:
            this.next();
            return this.finishNode(node, "VoidTypeAnnotation");
          case 80:
            this.next();
            return this.finishNode(node, "NullLiteralTypeAnnotation");
          case 74:
            this.next();
            return this.finishNode(node, "ThisTypeAnnotation");
          case 51:
            this.next();
            return this.finishNode(node, "ExistsTypeAnnotation");
          case 83:
            return this.flowParseTypeofType();
          default:
            if (tokenIsKeyword(this.state.type)) {
              const label = tokenLabelName(this.state.type);
              this.next();
              return super.createIdentifier(node, label);
            } else if (tokenIsIdentifier(this.state.type)) {
              if (this.isContextual(128)) {
                return this.flowParseInterfaceType();
              }
              return this.flowIdentToTypeAnnotation(startLoc, node, this.parseIdentifier());
            }
        }
        throw this.unexpected();
      }
      flowParsePostfixType() {
        const startLoc = this.state.startLoc;
        let type = this.flowParsePrimaryType();
        let seenOptionalIndexedAccess = false;
        while ((this.match(0) || this.match(14)) && !this.canInsertSemicolon()) {
          const node = this.startNodeAt(startLoc);
          const optional = this.eat(14);
          seenOptionalIndexedAccess = seenOptionalIndexedAccess || optional;
          this.expect(0);
          if (!optional && this.match(1)) {
            node.elementType = type;
            this.next();
            type = this.finishNode(node, "ArrayTypeAnnotation");
          } else {
            node.objectType = type;
            node.indexType = this.flowParseType();
            this.expect(1);
            if (seenOptionalIndexedAccess) {
              node.optional = optional;
              type = this.finishNode(node, "OptionalIndexedAccessType");
            } else {
              type = this.finishNode(node, "IndexedAccessType");
            }
          }
        }
        return type;
      }
      flowParsePrefixType() {
        const node = this.startNode();
        if (this.eat(13)) {
          node.typeAnnotation = this.flowParsePrefixType();
          return this.finishNode(node, "NullableTypeAnnotation");
        } else {
          return this.flowParsePostfixType();
        }
      }
      flowParseAnonFunctionWithoutParens() {
        const param = this.flowParsePrefixType();
        if (!this.state.noAnonFunctionType && this.eat(15)) {
          const node = this.startNodeAtNode(param);
          node.params = [this.reinterpretTypeAsFunctionTypeParam(param)];
          node.rest = null;
          node.this = null;
          node.returnType = this.flowParseType();
          node.typeParameters = null;
          return this.finishNode(node, "FunctionTypeAnnotation");
        }
        return param;
      }
      flowParseIntersectionType() {
        const node = this.startNode();
        this.eat(41);
        const type = this.flowParseAnonFunctionWithoutParens();
        node.types = [type];
        while (this.eat(41)) {
          node.types.push(this.flowParseAnonFunctionWithoutParens());
        }
        return node.types.length === 1 ? type : this.finishNode(node, "IntersectionTypeAnnotation");
      }
      flowParseUnionType() {
        const node = this.startNode();
        this.eat(39);
        const type = this.flowParseIntersectionType();
        node.types = [type];
        while (this.eat(39)) {
          node.types.push(this.flowParseIntersectionType());
        }
        return node.types.length === 1 ? type : this.finishNode(node, "UnionTypeAnnotation");
      }
      flowParseType() {
        const oldInType = this.state.inType;
        this.state.inType = true;
        const type = this.flowParseUnionType();
        this.state.inType = oldInType;
        return type;
      }
      flowParseTypeOrImplicitInstantiation() {
        if (this.state.type === 131 && this.state.value === "_") {
          const startLoc = this.state.startLoc;
          const node = this.parseIdentifier();
          return this.flowParseGenericType(startLoc, node);
        } else {
          return this.flowParseType();
        }
      }
      flowParseTypeAnnotation() {
        const node = this.startNode();
        node.typeAnnotation = this.flowParseTypeInitialiser();
        return this.finishNode(node, "TypeAnnotation");
      }
      flowParseTypeAnnotatableIdentifier() {
        const node = this.startNode();
        const name = this.parseIdentifierName();
        if (this.match(10)) {
          node.typeAnnotation = this.flowParseTypeAnnotation();
        }
        return this.createIdentifier(node, name);
      }
      typeCastToParameter(node) {
        node.expression.typeAnnotation = node.typeAnnotation;
        this.resetEndLocationFromNode(node.expression, node.typeAnnotation);
        return node.expression;
      }
      flowParseVariance() {
        let variance = null;
        if (this.match(49)) {
          variance = this.startNode();
          if (this.state.value === "+") {
            variance.kind = "plus";
          } else {
            variance.kind = "minus";
          }
          this.next();
          return this.finishNode(variance, "Variance");
        }
        return variance;
      }
      parseFunctionBody(node, allowExpressionBody, isMethod = false) {
        if (allowExpressionBody) {
          this.forwardNoArrowParamsConversionAt(node, () => super.parseFunctionBody(node, true, isMethod));
          return;
        }
        super.parseFunctionBody(node, false, isMethod);
      }
      parseFunctionBodyAndFinish(node, type, isMethod = false) {
        if (this.match(10)) {
          const typeNode = this.startNode();
          if (type === "FunctionDeclaration" || type === "FunctionExpression" || type === "ArrowFunctionExpression") {
            [typeNode.typeAnnotation, node.predicate] = this.flowParseTypeAndPredicateInitialiser(true);
          } else {
            typeNode.typeAnnotation = this.flowParseTypeInitialiser();
          }
          node.returnType = typeNode.typeAnnotation ? this.finishNode(typeNode, "TypeAnnotation") : null;
        }
        return super.parseFunctionBodyAndFinish(node, type, isMethod);
      }
      parseStatementLike(flags) {
        if (this.state.strict && this.isContextual(128)) {
          const lookahead = this.lookahead();
          if (tokenIsKeywordOrIdentifier(lookahead.type)) {
            const node = this.startNode();
            this.next();
            return this.flowParseInterface(node);
          }
        } else if (this.isContextual(125)) {
          const node = this.startNode();
          this.next();
          return this.flowParseEnumDeclaration(node);
        }
        const stmt = super.parseStatementLike(flags);
        if (this.flowPragma === void 0 && !this.isValidDirective(stmt)) {
          this.flowPragma = null;
        }
        return stmt;
      }
      parseExpressionStatement(node, expr, flags) {
        if (expr.type === "Identifier") {
          if (expr.name === "declare") {
            if (this.match(76) || tokenIsIdentifier(this.state.type) || this.match(64) || this.match(70) || this.match(78)) {
              return this.flowParseDeclare(node);
            }
          } else if (tokenIsIdentifier(this.state.type)) {
            if (expr.name === "interface") {
              return this.flowParseInterface(node);
            } else if (expr.name === "type") {
              return this.flowParseTypeAlias(node);
            } else if (expr.name === "opaque") {
              return this.flowParseOpaqueType(node, false);
            }
          }
        }
        return super.parseExpressionStatement(node, expr, flags);
      }
      shouldParseExportDeclaration() {
        const {
          type
        } = this.state;
        if (type === 125 || tokenIsFlowInterfaceOrTypeOrOpaque(type)) {
          return !this.state.containsEsc;
        }
        return super.shouldParseExportDeclaration();
      }
      isExportDefaultSpecifier() {
        const {
          type
        } = this.state;
        if (type === 125 || tokenIsFlowInterfaceOrTypeOrOpaque(type)) {
          return this.state.containsEsc;
        }
        return super.isExportDefaultSpecifier();
      }
      parseExportDefaultExpression() {
        if (this.isContextual(125)) {
          const node = this.startNode();
          this.next();
          return this.flowParseEnumDeclaration(node);
        }
        return super.parseExportDefaultExpression();
      }
      parseConditional(expr, startLoc, refExpressionErrors) {
        if (!this.match(13)) return expr;
        if (refExpressionErrors != null) {
          const nextCh = this.lookaheadCharCode();
          if (nextCh === 44 || nextCh === 61 || nextCh === 58 || nextCh === 41) {
            this.setOptionalParametersError(refExpressionErrors);
            return expr;
          }
        }
        this.expect(13);
        const state = this.state.clone();
        const node = this.startNodeAt(startLoc);
        let {
          consequent,
          failed
        } = this.tryParseConditionalConsequent();
        const result = this.getArrowLikeExpressions(consequent);
        let valid = result[0];
        const invalid = result[1];
        if (failed || invalid.length > 0) {
          if (invalid.length > 0) {
            this.state = state;
            for (let i = 0; i < invalid.length; i++) {
              this.noArrowAt.add(this.offsetToSourcePos(invalid[i].start));
            }
            ({
              consequent,
              failed
            } = this.tryParseConditionalConsequent());
            [valid] = this.getArrowLikeExpressions(consequent);
          }
          if (failed && valid.length > 1) {
            this.raise(FlowErrors.AmbiguousConditionalArrow, state.startLoc);
          }
          if (failed && valid.length === 1) {
            this.state = state;
            this.noArrowAt.add(this.offsetToSourcePos(valid[0].start));
            ({
              consequent
            } = this.tryParseConditionalConsequent());
          }
        }
        this.getArrowLikeExpressions(consequent, true);
        this.expect(10);
        node.test = expr;
        node.consequent = consequent;
        node.alternate = this.forwardNoArrowParamsConversionAt(node, () => this.parseMaybeAssign());
        return this.finishNode(node, "ConditionalExpression");
      }
      tryParseConditionalConsequent() {
        this.state.noArrowParamsConversionAt.push(this.state.start);
        const consequent = this.parseMaybeAssignAllowIn();
        const failed = !this.match(10);
        this.state.noArrowParamsConversionAt.pop();
        return {
          consequent,
          failed
        };
      }
      getArrowLikeExpressions(node, disallowInvalid) {
        const stack = [node];
        const arrows = [];
        while (stack.length !== 0) {
          const node2 = stack.pop();
          if (node2.type === "ArrowFunctionExpression") {
            if (node2.typeParameters || !node2.returnType) {
              this.finishArrowValidation(node2);
            } else {
              arrows.push(node2);
            }
            if (node2.body.type !== "BlockStatement") {
              stack.push(node2.body);
            }
          } else if (node2.type === "ConditionalExpression") {
            stack.push(node2.consequent);
            stack.push(node2.alternate);
          }
        }
        if (disallowInvalid) {
          arrows.forEach((node2) => this.finishArrowValidation(node2));
          return [arrows, []];
        }
        return partition(arrows, (node2) => node2.params.every((param) => this.isAssignable(param, true)));
      }
      finishArrowValidation(node) {
        this.toAssignableList(node.params, node.extra?.trailingCommaLoc, false);
        this.scope.enter(514 | 4);
        super.checkParams(node, false, true);
        this.scope.exit();
      }
      forwardNoArrowParamsConversionAt(node, parse2) {
        let result;
        if (this.state.noArrowParamsConversionAt.includes(this.offsetToSourcePos(node.start))) {
          this.state.noArrowParamsConversionAt.push(this.state.start);
          result = parse2();
          this.state.noArrowParamsConversionAt.pop();
        } else {
          result = parse2();
        }
        return result;
      }
      parseParenItem(node, startLoc) {
        const newNode = super.parseParenItem(node, startLoc);
        if (this.eat(13)) {
          newNode.optional = true;
          this.resetEndLocation(node);
        }
        if (this.match(10)) {
          const typeCastNode = this.startNodeAt(startLoc);
          typeCastNode.expression = newNode;
          typeCastNode.typeAnnotation = this.flowParseTypeAnnotation();
          return this.finishNode(typeCastNode, "TypeCastExpression");
        }
        return newNode;
      }
      assertModuleNodeAllowed(node) {
        if (node.type === "ImportDeclaration" && (node.importKind === "type" || node.importKind === "typeof") || node.type === "ExportNamedDeclaration" && node.exportKind === "type" || node.type === "ExportAllDeclaration" && node.exportKind === "type") {
          return;
        }
        super.assertModuleNodeAllowed(node);
      }
      parseExportDeclaration(node) {
        if (this.isContextual(129)) {
          node.exportKind = "type";
          const declarationNode = this.startNode();
          this.next();
          if (this.match(2)) {
            node.specifiers = this.parseExportSpecifiers(true);
            super.parseExportFrom(node);
            return null;
          } else {
            return this.flowParseTypeAlias(declarationNode);
          }
        } else if (this.isContextual(130)) {
          node.exportKind = "type";
          const declarationNode = this.startNode();
          this.next();
          return this.flowParseOpaqueType(declarationNode, false);
        } else if (this.isContextual(128)) {
          node.exportKind = "type";
          const declarationNode = this.startNode();
          this.next();
          return this.flowParseInterface(declarationNode);
        } else if (this.isContextual(125)) {
          node.exportKind = "value";
          const declarationNode = this.startNode();
          this.next();
          return this.flowParseEnumDeclaration(declarationNode);
        } else {
          return super.parseExportDeclaration(node);
        }
      }
      eatExportStar(node) {
        if (super.eatExportStar(node)) return true;
        if (this.isContextual(129) && this.lookahead().type === 51) {
          node.exportKind = "type";
          this.next();
          this.next();
          return true;
        }
        return false;
      }
      maybeParseExportNamespaceSpecifier(node) {
        const {
          startLoc
        } = this.state;
        const hasNamespace = super.maybeParseExportNamespaceSpecifier(node);
        if (hasNamespace && node.exportKind === "type") {
          this.unexpected(startLoc);
        }
        return hasNamespace;
      }
      maybeParseExportNamedSpecifiers(node) {
        if (!super.maybeParseExportNamedSpecifiers(node)) return false;
        const specifier = node.specifiers[node.specifiers.length - 1];
        if (node.exportKind === "type" && specifier?.type === "ExportNamespaceSpecifier") {
          this.unexpected(specifier.start);
        }
        return true;
      }
      parseClassId(node, isStatement, optionalId) {
        if ((!isStatement || optionalId) && this.isContextual(112)) {
          node.id = null;
          return;
        }
        super.parseClassId(node, isStatement, optionalId);
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterDeclaration();
        }
      }
      parseClassMember(classBody, member, state) {
        const {
          startLoc
        } = this.state;
        if (this.isContextual(124)) {
          if (super.parseClassMemberFromModifier(classBody, member)) {
            return;
          }
          member.declare = true;
        }
        super.parseClassMember(classBody, member, state);
        if (member.declare) {
          if (member.type !== "ClassProperty" && member.type !== "ClassPrivateProperty" && member.type !== "PropertyDefinition") {
            this.raise(FlowErrors.DeclareClassElement, startLoc);
          } else if (member.value) {
            this.raise(FlowErrors.DeclareClassFieldInitializer, member.value);
          }
        }
      }
      isIterator(word) {
        return word === "iterator" || word === "asyncIterator";
      }
      readIterator() {
        const word = super.readWord1();
        const fullWord = "@@" + word;
        if (!this.isIterator(word) || !this.state.inType) {
          this.raise(Errors.InvalidIdentifier, this.state.curPosition(), {
            identifierName: fullWord
          });
        }
        this.finishToken(131, fullWord);
      }
      getTokenFromCode(code2) {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (code2 === 123 && next === 124) {
          this.finishOp(3, 2);
        } else if (this.state.inType && (code2 === 62 || code2 === 60)) {
          this.finishOp(code2 === 62 ? 44 : 43, 1);
        } else if (this.state.inType && code2 === 63) {
          if (next === 46) {
            this.finishOp(14, 2);
          } else {
            this.finishOp(13, 1);
          }
        } else if (isIteratorStart(code2, next, this.input.charCodeAt(this.state.pos + 2))) {
          this.state.pos += 2;
          this.readIterator();
        } else {
          super.getTokenFromCode(code2);
        }
      }
      isAssignable(node, isBinding) {
        if (node.type === "TypeCastExpression") {
          return this.isAssignable(node.expression, isBinding);
        } else {
          return super.isAssignable(node, isBinding);
        }
      }
      toAssignable(node, isLHS = false) {
        if (!isLHS && node.type === "AssignmentExpression" && node.left.type === "TypeCastExpression") {
          node.left = this.typeCastToParameter(node.left);
        }
        super.toAssignable(node, isLHS);
      }
      toAssignableListItem(exprList, index, isLHS) {
        const node = exprList[index];
        if (node.type === "TypeCastExpression") {
          exprList[index] = this.typeCastToParameter(node);
        }
        super.toAssignableListItem(exprList, index, isLHS);
      }
      toReferencedList(exprList, isParenthesizedExpr) {
        for (let i = 0; i < exprList.length; i++) {
          const expr = exprList[i];
          if (expr?.type === "TypeCastExpression" && !expr.extra?.parenthesized && (exprList.length > 1 || !isParenthesizedExpr)) {
            this.raise(FlowErrors.TypeCastInPattern, expr.typeAnnotation);
          }
        }
        return exprList;
      }
      parseArrayLike(close, refExpressionErrors) {
        const node = super.parseArrayLike(close, refExpressionErrors);
        if (node.type === "ArrayExpression") {
          this.toReferencedList(node.elements);
        }
        return node;
      }
      isValidLVal(type, disallowCallExpression, isParenthesized, binding) {
        return type === "TypeCastExpression" || super.isValidLVal(type, disallowCallExpression, isParenthesized, binding);
      }
      parseClassProperty(node) {
        if (this.match(10)) {
          node.typeAnnotation = this.flowParseTypeAnnotation();
        }
        return super.parseClassProperty(node);
      }
      parseClassPrivateProperty(node) {
        if (this.match(10)) {
          node.typeAnnotation = this.flowParseTypeAnnotation();
        }
        return super.parseClassPrivateProperty(node);
      }
      isClassMethod() {
        return this.match(43) || super.isClassMethod();
      }
      isClassProperty() {
        return this.match(10) || super.isClassProperty();
      }
      isNonstaticConstructor(method) {
        return !this.match(10) && super.isNonstaticConstructor(method);
      }
      pushClassMethod(classBody, method, isGenerator, isAsync, isConstructor, allowsDirectSuper) {
        if (method.variance) {
          this.unexpected(method.variance.start);
        }
        delete method.variance;
        if (this.match(43)) {
          method.typeParameters = this.flowParseTypeParameterDeclaration();
        }
        super.pushClassMethod(classBody, method, isGenerator, isAsync, isConstructor, allowsDirectSuper);
        if (method.params && isConstructor) {
          const params = method.params;
          if (params.length > 0 && this.isThisParam(params[0])) {
            this.raise(FlowErrors.ThisParamBannedInConstructor, method);
          }
        } else if (method.type === "MethodDefinition" && isConstructor && method.value.params) {
          const params = method.value.params;
          if (params.length > 0 && this.isThisParam(params[0])) {
            this.raise(FlowErrors.ThisParamBannedInConstructor, method);
          }
        }
      }
      pushClassPrivateMethod(classBody, method, isGenerator, isAsync) {
        if (method.variance) {
          this.unexpected(method.variance.start);
        }
        delete method.variance;
        if (this.match(43)) {
          method.typeParameters = this.flowParseTypeParameterDeclaration();
        }
        super.pushClassPrivateMethod(classBody, method, isGenerator, isAsync);
      }
      flowParseClassImplements() {
        const node = this.startNode();
        node.id = this.flowParseRestrictedIdentifier(true);
        if (this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterInstantiation();
        } else {
          node.typeParameters = null;
        }
        return this.finishNode(node, "ClassImplements");
      }
      parseClassSuper(node) {
        super.parseClassSuper(node);
        if (node.superClass && (this.match(43) || this.match(47))) {
          node.superTypeArguments = this.flowParseTypeParameterInstantiationInExpression();
        }
        if (this.eatContextual(112)) {
          const implemented = node.implements = [];
          do {
            implemented.push(this.flowParseClassImplements());
          } while (this.eat(8));
        }
      }
      checkGetterSetterParams(method) {
        super.checkGetterSetterParams(method);
        const params = this.getObjectOrClassMethodParams(method);
        if (params.length > 0) {
          const param = params[0];
          if (this.isThisParam(param) && method.kind === "get") {
            this.raise(FlowErrors.GetterMayNotHaveThisParam, param);
          } else if (this.isThisParam(param)) {
            this.raise(FlowErrors.SetterMayNotHaveThisParam, param);
          }
        }
      }
      parsePropertyNamePrefixOperator(node) {
        node.variance = this.flowParseVariance();
      }
      parseObjPropValue(prop, startLoc, isGenerator, isAsync, isPattern, isAccessor, refExpressionErrors) {
        if (prop.variance) {
          this.unexpected(prop.variance.start);
        }
        delete prop.variance;
        let typeParameters;
        if (this.match(43) && !isAccessor) {
          typeParameters = this.flowParseTypeParameterDeclaration();
          if (!this.match(6)) this.unexpected();
        }
        const result = super.parseObjPropValue(prop, startLoc, isGenerator, isAsync, isPattern, isAccessor, refExpressionErrors);
        if (typeParameters) {
          (result.value || result).typeParameters = typeParameters;
        }
        return result;
      }
      parseFunctionParamType(param) {
        if (this.eat(13)) {
          if (param.type !== "Identifier") {
            this.raise(FlowErrors.PatternIsOptional, param);
          }
          if (this.isThisParam(param)) {
            this.raise(FlowErrors.ThisParamMayNotBeOptional, param);
          }
          param.optional = true;
        }
        if (this.match(10)) {
          param.typeAnnotation = this.flowParseTypeAnnotation();
        } else if (this.isThisParam(param)) {
          this.raise(FlowErrors.ThisParamAnnotationRequired, param);
        }
        if (this.match(25) && this.isThisParam(param)) {
          this.raise(FlowErrors.ThisParamNoDefault, param);
        }
        this.resetEndLocation(param);
        return param;
      }
      parseMaybeDefault(startLoc, left) {
        const node = super.parseMaybeDefault(startLoc, left);
        if (node.type === "AssignmentPattern" && node.typeAnnotation && node.right.start < node.typeAnnotation.start) {
          this.raise(FlowErrors.TypeBeforeInitializer, node.typeAnnotation);
        }
        return node;
      }
      parseImportSpecifierLocal(node, specifier, type) {
        specifier.local = hasTypeImportKind(node) ? this.flowParseRestrictedIdentifier(true, true) : this.parseIdentifier();
        node.specifiers.push(this.finishImportSpecifier(specifier, type));
      }
      isPotentialImportPhase(isExport) {
        if (super.isPotentialImportPhase(isExport)) return true;
        if (this.isContextual(129)) {
          if (!isExport) return true;
          const ch = this.lookaheadCharCode();
          return ch === 123 || ch === 42;
        }
        return !isExport && this.isContextual(83);
      }
      applyImportPhase(node, isExport, phase, loc) {
        super.applyImportPhase(node, isExport, phase, loc);
        if (isExport) {
          if (!phase && this.match(61)) {
            return;
          }
          node.exportKind = phase === "type" ? phase : "value";
        } else {
          if (phase === "type" && this.match(51)) this.unexpected();
          node.importKind = phase === "type" || phase === "typeof" ? phase : "value";
        }
      }
      parseNamedOrFilteredImportSpecifiers(node) {
        super.parseNamedOrFilteredImportSpecifiers(node);
        const specifier = node.specifiers[node.specifiers.length - 1];
        if (hasTypeImportKind(node) && specifier?.type === "ImportNamespaceSpecifier") {
          this.unexpected(specifier.start);
        }
      }
      parseImportSpecifier(specifier, importedIsString, isInTypeOnlyImport, isMaybeTypeOnly) {
        const firstIdent = specifier.imported;
        let specifierTypeKind = null;
        if (firstIdent.type === "Identifier") {
          if (firstIdent.name === "type") {
            specifierTypeKind = "type";
          } else if (firstIdent.name === "typeof") {
            specifierTypeKind = "typeof";
          }
        }
        if (this.isContextual(90) && !this.isLookaheadContextual("as")) {
          const as_ident = this.parseIdentifier(true);
          if (specifierTypeKind !== null && !tokenIsKeywordOrIdentifier(this.state.type)) {
            specifier.imported = as_ident;
            specifier.importKind = specifierTypeKind;
            specifier.local = this.cloneIdentifier(as_ident);
          } else {
            specifier.imported = firstIdent;
            specifier.importKind = null;
            specifier.local = this.parseIdentifier();
          }
        } else {
          if (specifierTypeKind !== null && tokenIsKeywordOrIdentifier(this.state.type)) {
            specifier.imported = this.parseIdentifier(true);
            specifier.importKind = specifierTypeKind;
          } else {
            specifier.imported = firstIdent;
            specifier.importKind = null;
          }
          if (this.eatContextual(90)) {
            specifier.local = this.parseIdentifier();
          } else {
            specifier.local = this.cloneIdentifier(specifier.imported);
          }
        }
        return this.finishNode(specifier, "ImportSpecifier");
      }
      checkImportSpecifier(specifier, isInTypeOnlyImport) {
        const specifierIsTypeImport = hasTypeImportKind(specifier);
        const isTypeImport = isInTypeOnlyImport || specifierIsTypeImport;
        if (isTypeImport) {
          if (isInTypeOnlyImport && specifierIsTypeImport) {
            this.raise(FlowErrors.ImportTypeShorthandOnlyInPureImport, specifier);
          }
          const {
            local
          } = specifier;
          this.checkReservedType(local.name, local.start, true);
        }
        super.checkImportSpecifier(specifier, isInTypeOnlyImport, 8201, !isTypeImport);
      }
      parseBindingAtom() {
        switch (this.state.type) {
          case 74:
            return this.parseIdentifier(true);
          default:
            return super.parseBindingAtom();
        }
      }
      parseFunctionParams(node, isConstructor) {
        const kind = node.kind;
        if (kind !== "get" && kind !== "set" && this.match(43)) {
          node.typeParameters = this.flowParseTypeParameterDeclaration();
        }
        super.parseFunctionParams(node, isConstructor);
      }
      parseVarId(decl, kind) {
        super.parseVarId(decl, kind);
        if (this.match(10)) {
          decl.id.typeAnnotation = this.flowParseTypeAnnotation();
          this.resetEndLocation(decl.id);
        }
      }
      parseAsyncArrowFromCallExpression(node, call) {
        if (this.match(10)) {
          const oldNoAnonFunctionType = this.state.noAnonFunctionType;
          this.state.noAnonFunctionType = true;
          node.returnType = this.flowParseTypeAnnotation();
          this.state.noAnonFunctionType = oldNoAnonFunctionType;
        }
        return super.parseAsyncArrowFromCallExpression(node, call);
      }
      parseAsyncArrowHead(startLoc) {
        return this.match(10) ? this.startNodeAt(startLoc) : super.parseAsyncArrowHead(startLoc);
      }
      parseMaybeAssign(refExpressionErrors, isParenItem) {
        let state = null;
        let jsx2;
        if (this.hasPlugin("jsx") && (this.match(141) || this.match(43))) {
          state = this.state.clone();
          jsx2 = this.tryParse(() => super.parseMaybeAssign(refExpressionErrors, isParenItem), state);
          if (!jsx2.error) return jsx2.node;
          const {
            context
          } = this.state;
          const currentContext = context[context.length - 1];
          if (currentContext === types.j_oTag || currentContext === types.j_expr) {
            context.pop();
          }
        }
        if (jsx2?.error || this.match(43)) {
          state = state || this.state.clone();
          let typeParameters;
          const arrow = this.tryParse((abort) => {
            typeParameters = this.flowParseTypeParameterDeclaration();
            const arrowExpression2 = this.forwardNoArrowParamsConversionAt(typeParameters, () => {
              const result = super.parseMaybeAssign(refExpressionErrors, isParenItem);
              this.resetStartLocationFromNode(result, typeParameters);
              return result;
            });
            if (arrowExpression2.extra?.parenthesized) abort();
            const expr = this.maybeUnwrapTypeCastExpression(arrowExpression2);
            if (expr.type !== "ArrowFunctionExpression") abort();
            expr.typeParameters = typeParameters;
            this.resetStartLocationFromNode(expr, typeParameters);
            return arrowExpression2;
          }, state);
          let arrowExpression = null;
          if (arrow.node && this.maybeUnwrapTypeCastExpression(arrow.node).type === "ArrowFunctionExpression") {
            if (!arrow.error && !arrow.aborted) {
              if (arrow.node.async) {
                this.raise(FlowErrors.UnexpectedTypeParameterBeforeAsyncArrowFunction, typeParameters);
              }
              return arrow.node;
            }
            arrowExpression = arrow.node;
          }
          if (jsx2?.node) {
            this.state = jsx2.failState;
            return jsx2.node;
          }
          if (arrowExpression) {
            this.state = arrow.failState;
            return arrowExpression;
          }
          if (jsx2?.thrown) throw jsx2.error;
          if (arrow.thrown) throw arrow.error;
          throw this.raise(FlowErrors.UnexpectedTokenAfterTypeParameter, typeParameters);
        }
        return super.parseMaybeAssign(refExpressionErrors, isParenItem);
      }
      parseArrow(node) {
        if (this.match(10)) {
          const result = this.tryParse(() => {
            const oldNoAnonFunctionType = this.state.noAnonFunctionType;
            this.state.noAnonFunctionType = true;
            const typeNode = this.startNode();
            [typeNode.typeAnnotation, node.predicate] = this.flowParseTypeAndPredicateInitialiser(true);
            this.state.noAnonFunctionType = oldNoAnonFunctionType;
            if (this.canInsertSemicolon()) this.unexpected();
            if (!this.match(15)) this.unexpected();
            return typeNode;
          });
          if (result.thrown) return null;
          if (result.error) this.state = result.failState;
          node.returnType = result.node.typeAnnotation ? this.finishNode(result.node, "TypeAnnotation") : null;
        }
        return super.parseArrow(node);
      }
      shouldParseArrow(params) {
        return this.match(10) || super.shouldParseArrow(params);
      }
      setArrowFunctionParameters(node, params) {
        if (this.state.noArrowParamsConversionAt.includes(this.offsetToSourcePos(node.start))) {
          node.params = params;
        } else {
          super.setArrowFunctionParameters(node, params);
        }
      }
      checkParams(node, allowDuplicates, isArrowFunction, strictModeChanged = true) {
        if (isArrowFunction && this.state.noArrowParamsConversionAt.includes(this.offsetToSourcePos(node.start))) {
          return;
        }
        for (let i = 0; i < node.params.length; i++) {
          if (this.isThisParam(node.params[i]) && i > 0) {
            this.raise(FlowErrors.ThisParamMustBeFirst, node.params[i]);
          }
        }
        super.checkParams(node, allowDuplicates, isArrowFunction, strictModeChanged);
      }
      parseParenAndDistinguishExpression(canStartArrow) {
        return super.parseParenAndDistinguishExpression(canStartArrow && !this.noArrowAt.has(this.state.start));
      }
      parseSubscripts(base, startLoc, noCalls) {
        if (base.type === "Identifier" && base.name === "async" && this.noArrowAt.has(this.offsetToSourcePos(startLoc.index))) {
          this.next();
          const node = this.startNodeAt(startLoc);
          node.callee = base;
          node.arguments = super.parseCallExpressionArguments();
          base = this.finishNode(node, "CallExpression");
        } else if (this.match(43) && this.atPossibleAsyncArrow(base)) {
          const state = this.state.clone();
          const arrow = this.tryParse((abort) => this.parseAsyncArrowWithTypeParameters(startLoc) || abort(), state);
          if (!arrow.error && !arrow.aborted) return arrow.node;
          const result = this.tryParse(() => super.parseSubscripts(base, startLoc, noCalls), state);
          if (result.node && !result.error) return result.node;
          if (arrow.node) {
            this.state = arrow.failState;
            return arrow.node;
          }
          if (result.node) {
            this.state = result.failState;
            return result.node;
          }
          throw arrow.error || result.error;
        }
        return super.parseSubscripts(base, startLoc, noCalls);
      }
      parseSubscript(base, startLoc, noCalls, subscriptState) {
        if (this.match(14) && this.isLookaheadToken_lt()) {
          subscriptState.optionalChainMember = true;
          if (noCalls) {
            subscriptState.stop = true;
            return base;
          }
          this.next();
          const node = this.startNodeAt(startLoc);
          node.callee = base;
          node.typeArguments = this.flowParseTypeParameterInstantiationInExpression();
          this.expect(6);
          node.arguments = this.parseCallExpressionArguments();
          node.optional = true;
          return this.finishCallExpression(node, true);
        } else if (!noCalls && this.shouldParseTypes() && (this.match(43) || this.match(47))) {
          const node = this.startNodeAt(startLoc);
          node.callee = base;
          const result = this.tryParse(() => {
            node.typeArguments = this.flowParseTypeParameterInstantiationCallOrNew();
            this.expect(6);
            node.arguments = super.parseCallExpressionArguments();
            if (subscriptState.optionalChainMember) {
              node.optional = false;
            }
            return this.finishCallExpression(node, subscriptState.optionalChainMember);
          });
          if (result.node) {
            if (result.error) this.state = result.failState;
            return result.node;
          }
        }
        return super.parseSubscript(base, startLoc, noCalls, subscriptState);
      }
      parseNewCallee(node) {
        super.parseNewCallee(node);
        let targs = null;
        if (this.shouldParseTypes() && this.match(43)) {
          targs = this.tryParse(() => this.flowParseTypeParameterInstantiationCallOrNew()).node;
        }
        node.typeArguments = targs;
      }
      parseAsyncArrowWithTypeParameters(startLoc) {
        const node = this.startNodeAt(startLoc);
        this.parseFunctionParams(node, false);
        if (!this.parseArrow(node)) return;
        return super.parseArrowExpression(node, void 0, true);
      }
      readToken_mult_modulo(code2) {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (code2 === 42 && next === 47 && this.state.hasFlowComment) {
          this.state.hasFlowComment = false;
          this.state.pos += 2;
          this.nextToken();
          return;
        }
        super.readToken_mult_modulo(code2);
      }
      readToken_pipe_amp(code2) {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (code2 === 124 && next === 125) {
          this.finishOp(5, 2);
          return;
        }
        super.readToken_pipe_amp(code2);
      }
      parseTopLevel(file, program) {
        const fileNode = super.parseTopLevel(file, program);
        if (this.state.hasFlowComment) {
          this.raise(FlowErrors.UnterminatedFlowComment, this.state.curPosition());
        }
        return fileNode;
      }
      skipBlockComment() {
        if (this.hasPlugin("flowComments") && this.skipFlowComment()) {
          if (this.state.hasFlowComment) {
            throw this.raise(FlowErrors.NestedFlowComment, this.state.startLoc);
          }
          this.hasFlowCommentCompletion();
          const commentSkip = this.skipFlowComment();
          if (commentSkip) {
            this.state.pos += commentSkip;
            this.state.hasFlowComment = true;
          }
          return;
        }
        return super.skipBlockComment(this.state.hasFlowComment ? "*-/" : "*/");
      }
      skipFlowComment() {
        const {
          pos
        } = this.state;
        let shiftToFirstNonWhiteSpace = 2;
        while ([32, 9].includes(this.input.charCodeAt(pos + shiftToFirstNonWhiteSpace))) {
          shiftToFirstNonWhiteSpace++;
        }
        const ch2 = this.input.charCodeAt(shiftToFirstNonWhiteSpace + pos);
        const ch3 = this.input.charCodeAt(shiftToFirstNonWhiteSpace + pos + 1);
        if (ch2 === 58 && ch3 === 58) {
          return shiftToFirstNonWhiteSpace + 2;
        }
        if (this.input.slice(shiftToFirstNonWhiteSpace + pos, shiftToFirstNonWhiteSpace + pos + 12) === "flow-include") {
          return shiftToFirstNonWhiteSpace + 12;
        }
        if (ch2 === 58 && ch3 !== 58) {
          return shiftToFirstNonWhiteSpace;
        }
        return false;
      }
      hasFlowCommentCompletion() {
        const end = this.input.indexOf("*/", this.state.pos);
        if (end === -1) {
          throw this.raise(Errors.UnterminatedComment, this.state.curPosition());
        }
      }
      flowEnumErrorBooleanMemberNotInitialized(loc, names) {
        this.raise(FlowErrors.EnumBooleanMemberNotInitialized, loc, names);
      }
      flowEnumErrorInvalidMemberInitializer(loc, enumContext) {
        return this.raise(!enumContext.explicitType ? FlowErrors.EnumInvalidMemberInitializerUnknownType : enumContext.explicitType === "symbol" ? FlowErrors.EnumInvalidMemberInitializerSymbolType : FlowErrors.EnumInvalidMemberInitializerPrimaryType, loc, enumContext);
      }
      flowEnumErrorNumberMemberNotInitialized(loc, details) {
        this.raise(FlowErrors.EnumNumberMemberNotInitialized, loc, details);
      }
      flowEnumErrorStringMemberInconsistentlyInitialized(node, details) {
        this.raise(FlowErrors.EnumStringMemberInconsistentlyInitialized, node, details);
      }
      flowEnumMemberInit() {
        const startLoc = this.state.startLoc;
        const endOfInit = () => this.match(8) || this.match(4);
        switch (this.state.type) {
          case 134: {
            const literal = this.parseNumericLiteral(this.state.value);
            if (endOfInit()) {
              return {
                type: "number",
                loc: literal.start,
                value: literal
              };
            }
            break;
          }
          case 133: {
            const literal = this.parseStringLiteral(this.state.value);
            if (endOfInit()) {
              return {
                type: "string",
                loc: literal.start,
                value: literal
              };
            }
            break;
          }
          case 81:
          case 82: {
            const literal = this.parseBooleanLiteral(this.match(81));
            if (endOfInit()) {
              return {
                type: "boolean",
                loc: literal.start,
                value: literal
              };
            }
          }
        }
        return {
          type: "invalid",
          loc: startLoc
        };
      }
      flowEnumMemberRaw() {
        const loc = this.state.startLoc;
        const id = this.parseIdentifier(true);
        const init = this.eat(25) ? this.flowEnumMemberInit() : {
          type: "none",
          loc
        };
        return {
          id,
          init
        };
      }
      flowEnumCheckExplicitTypeMismatch(loc, context, expectedType) {
        const {
          explicitType
        } = context;
        if (explicitType === null) {
          return;
        }
        if (explicitType !== expectedType) {
          this.flowEnumErrorInvalidMemberInitializer(loc, context);
        }
      }
      flowEnumMembers({
        enumName,
        explicitType
      }) {
        const seenNames = /* @__PURE__ */ new Set();
        const members = {
          booleanMembers: [],
          numberMembers: [],
          stringMembers: [],
          defaultedMembers: []
        };
        let hasUnknownMembers = false;
        while (!this.match(4)) {
          if (this.eat(17)) {
            hasUnknownMembers = true;
            break;
          }
          const memberNode = this.startNode();
          const {
            id,
            init
          } = this.flowEnumMemberRaw();
          const memberName = id.name;
          if (memberName === "") {
            continue;
          }
          if (/^[a-z]/.test(memberName)) {
            this.raise(FlowErrors.EnumInvalidMemberName, id, {
              memberName,
              suggestion: memberName[0].toUpperCase() + memberName.slice(1),
              enumName
            });
          }
          if (seenNames.has(memberName)) {
            this.raise(FlowErrors.EnumDuplicateMemberName, id, {
              memberName,
              enumName
            });
          }
          seenNames.add(memberName);
          const context = {
            enumName,
            explicitType,
            memberName
          };
          memberNode.id = id;
          switch (init.type) {
            case "boolean": {
              this.flowEnumCheckExplicitTypeMismatch(init.loc, context, "boolean");
              memberNode.init = init.value;
              members.booleanMembers.push(this.finishNode(memberNode, "EnumBooleanMember"));
              break;
            }
            case "number": {
              this.flowEnumCheckExplicitTypeMismatch(init.loc, context, "number");
              memberNode.init = init.value;
              members.numberMembers.push(this.finishNode(memberNode, "EnumNumberMember"));
              break;
            }
            case "string": {
              this.flowEnumCheckExplicitTypeMismatch(init.loc, context, "string");
              memberNode.init = init.value;
              members.stringMembers.push(this.finishNode(memberNode, "EnumStringMember"));
              break;
            }
            case "invalid": {
              throw this.flowEnumErrorInvalidMemberInitializer(init.loc, context);
            }
            case "none": {
              switch (explicitType) {
                case "boolean":
                  this.flowEnumErrorBooleanMemberNotInitialized(init.loc, context);
                  break;
                case "number":
                  this.flowEnumErrorNumberMemberNotInitialized(init.loc, context);
                  break;
                default:
                  members.defaultedMembers.push(this.finishNode(memberNode, "EnumDefaultedMember"));
              }
            }
          }
          if (!this.match(4)) {
            this.expect(8);
          }
        }
        return {
          members,
          hasUnknownMembers
        };
      }
      flowEnumStringMembers(initializedMembers, defaultedMembers, {
        enumName
      }) {
        if (initializedMembers.length === 0) {
          return defaultedMembers;
        } else if (defaultedMembers.length === 0) {
          return initializedMembers;
        } else if (defaultedMembers.length > initializedMembers.length) {
          for (const member of initializedMembers) {
            this.flowEnumErrorStringMemberInconsistentlyInitialized(member, {
              enumName
            });
          }
          return defaultedMembers;
        } else {
          for (const member of defaultedMembers) {
            this.flowEnumErrorStringMemberInconsistentlyInitialized(member, {
              enumName
            });
          }
          return initializedMembers;
        }
      }
      flowEnumParseExplicitType({
        enumName
      }) {
        if (!this.eatContextual(99)) return null;
        if (!tokenIsIdentifier(this.state.type)) {
          throw this.raise(FlowErrors.EnumInvalidExplicitTypeUnknownSupplied, this.state.startLoc, {
            enumName
          });
        }
        const {
          value
        } = this.state;
        this.next();
        if (value !== "boolean" && value !== "number" && value !== "string" && value !== "symbol") {
          this.raise(FlowErrors.EnumInvalidExplicitType, this.state.startLoc, {
            enumName,
            invalidEnumType: value
          });
        }
        return value;
      }
      flowEnumBody(node, id) {
        const enumName = id.name;
        const nameLoc = id.start;
        const explicitType = this.flowEnumParseExplicitType({
          enumName
        });
        this.expect(2);
        const {
          members,
          hasUnknownMembers
        } = this.flowEnumMembers({
          enumName,
          explicitType
        });
        node.hasUnknownMembers = hasUnknownMembers;
        switch (explicitType) {
          case "boolean":
            node.explicitType = true;
            node.members = members.booleanMembers;
            this.expect(4);
            return this.finishNode(node, "EnumBooleanBody");
          case "number":
            node.explicitType = true;
            node.members = members.numberMembers;
            this.expect(4);
            return this.finishNode(node, "EnumNumberBody");
          case "string":
            node.explicitType = true;
            node.members = this.flowEnumStringMembers(members.stringMembers, members.defaultedMembers, {
              enumName
            });
            this.expect(4);
            return this.finishNode(node, "EnumStringBody");
          case "symbol":
            node.members = members.defaultedMembers;
            this.expect(4);
            return this.finishNode(node, "EnumSymbolBody");
          default: {
            const empty = () => {
              node.members = [];
              this.expect(4);
              return this.finishNode(node, "EnumStringBody");
            };
            node.explicitType = false;
            const boolsLen = members.booleanMembers.length;
            const numsLen = members.numberMembers.length;
            const strsLen = members.stringMembers.length;
            const defaultedLen = members.defaultedMembers.length;
            if (!boolsLen && !numsLen && !strsLen && !defaultedLen) {
              return empty();
            } else if (!boolsLen && !numsLen) {
              node.members = this.flowEnumStringMembers(members.stringMembers, members.defaultedMembers, {
                enumName
              });
              this.expect(4);
              return this.finishNode(node, "EnumStringBody");
            } else if (!numsLen && !strsLen && boolsLen >= defaultedLen) {
              for (const member of members.defaultedMembers) {
                this.flowEnumErrorBooleanMemberNotInitialized(member.start, {
                  enumName,
                  memberName: member.id.name
                });
              }
              node.members = members.booleanMembers;
              this.expect(4);
              return this.finishNode(node, "EnumBooleanBody");
            } else if (!boolsLen && !strsLen && numsLen >= defaultedLen) {
              for (const member of members.defaultedMembers) {
                this.flowEnumErrorNumberMemberNotInitialized(member.start, {
                  enumName,
                  memberName: member.id.name
                });
              }
              node.members = members.numberMembers;
              this.expect(4);
              return this.finishNode(node, "EnumNumberBody");
            } else {
              this.raise(FlowErrors.EnumInconsistentMemberValues, nameLoc, {
                enumName
              });
              return empty();
            }
          }
        }
      }
      flowParseEnumDeclaration(node) {
        const id = this.parseIdentifier();
        node.id = id;
        node.body = this.flowEnumBody(this.startNode(), id);
        return this.finishNode(node, "EnumDeclaration");
      }
      jsxParseOpeningElementAfterName(node) {
        if (this.shouldParseTypes()) {
          if (this.match(43) || this.match(47)) {
            node.typeArguments = this.flowParseTypeParameterInstantiationInExpression();
          }
        }
        return super.jsxParseOpeningElementAfterName(node);
      }
      isLookaheadToken_lt() {
        const next = this.nextTokenStart();
        if (this.input.charCodeAt(next) === 60) {
          const afterNext = this.input.charCodeAt(next + 1);
          return afterNext !== 60 && afterNext !== 61;
        }
        return false;
      }
      reScan_lt_gt() {
        const {
          type
        } = this.state;
        if (type === 43) {
          this.state.pos -= 1;
          this.readToken_lt();
        } else if (type === 44) {
          this.state.pos -= 1;
          this.readToken_gt();
        }
      }
      reScan_lt() {
        const {
          type
        } = this.state;
        if (type === 47) {
          this.state.pos -= 2;
          this.finishOp(43, 1);
          return 43;
        }
        return type;
      }
      maybeUnwrapTypeCastExpression(node) {
        return node.type === "TypeCastExpression" ? node.expression : node;
      }
    };
    entities = {
      __proto__: null,
      quot: '"',
      amp: "&",
      apos: "'",
      lt: "<",
      gt: ">",
      nbsp: "\xA0",
      iexcl: "\xA1",
      cent: "\xA2",
      pound: "\xA3",
      curren: "\xA4",
      yen: "\xA5",
      brvbar: "\xA6",
      sect: "\xA7",
      uml: "\xA8",
      copy: "\xA9",
      ordf: "\xAA",
      laquo: "\xAB",
      not: "\xAC",
      shy: "\xAD",
      reg: "\xAE",
      macr: "\xAF",
      deg: "\xB0",
      plusmn: "\xB1",
      sup2: "\xB2",
      sup3: "\xB3",
      acute: "\xB4",
      micro: "\xB5",
      para: "\xB6",
      middot: "\xB7",
      cedil: "\xB8",
      sup1: "\xB9",
      ordm: "\xBA",
      raquo: "\xBB",
      frac14: "\xBC",
      frac12: "\xBD",
      frac34: "\xBE",
      iquest: "\xBF",
      Agrave: "\xC0",
      Aacute: "\xC1",
      Acirc: "\xC2",
      Atilde: "\xC3",
      Auml: "\xC4",
      Aring: "\xC5",
      AElig: "\xC6",
      Ccedil: "\xC7",
      Egrave: "\xC8",
      Eacute: "\xC9",
      Ecirc: "\xCA",
      Euml: "\xCB",
      Igrave: "\xCC",
      Iacute: "\xCD",
      Icirc: "\xCE",
      Iuml: "\xCF",
      ETH: "\xD0",
      Ntilde: "\xD1",
      Ograve: "\xD2",
      Oacute: "\xD3",
      Ocirc: "\xD4",
      Otilde: "\xD5",
      Ouml: "\xD6",
      times: "\xD7",
      Oslash: "\xD8",
      Ugrave: "\xD9",
      Uacute: "\xDA",
      Ucirc: "\xDB",
      Uuml: "\xDC",
      Yacute: "\xDD",
      THORN: "\xDE",
      szlig: "\xDF",
      agrave: "\xE0",
      aacute: "\xE1",
      acirc: "\xE2",
      atilde: "\xE3",
      auml: "\xE4",
      aring: "\xE5",
      aelig: "\xE6",
      ccedil: "\xE7",
      egrave: "\xE8",
      eacute: "\xE9",
      ecirc: "\xEA",
      euml: "\xEB",
      igrave: "\xEC",
      iacute: "\xED",
      icirc: "\xEE",
      iuml: "\xEF",
      eth: "\xF0",
      ntilde: "\xF1",
      ograve: "\xF2",
      oacute: "\xF3",
      ocirc: "\xF4",
      otilde: "\xF5",
      ouml: "\xF6",
      divide: "\xF7",
      oslash: "\xF8",
      ugrave: "\xF9",
      uacute: "\xFA",
      ucirc: "\xFB",
      uuml: "\xFC",
      yacute: "\xFD",
      thorn: "\xFE",
      yuml: "\xFF",
      OElig: "\u0152",
      oelig: "\u0153",
      Scaron: "\u0160",
      scaron: "\u0161",
      Yuml: "\u0178",
      fnof: "\u0192",
      circ: "\u02C6",
      tilde: "\u02DC",
      Alpha: "\u0391",
      Beta: "\u0392",
      Gamma: "\u0393",
      Delta: "\u0394",
      Epsilon: "\u0395",
      Zeta: "\u0396",
      Eta: "\u0397",
      Theta: "\u0398",
      Iota: "\u0399",
      Kappa: "\u039A",
      Lambda: "\u039B",
      Mu: "\u039C",
      Nu: "\u039D",
      Xi: "\u039E",
      Omicron: "\u039F",
      Pi: "\u03A0",
      Rho: "\u03A1",
      Sigma: "\u03A3",
      Tau: "\u03A4",
      Upsilon: "\u03A5",
      Phi: "\u03A6",
      Chi: "\u03A7",
      Psi: "\u03A8",
      Omega: "\u03A9",
      alpha: "\u03B1",
      beta: "\u03B2",
      gamma: "\u03B3",
      delta: "\u03B4",
      epsilon: "\u03B5",
      zeta: "\u03B6",
      eta: "\u03B7",
      theta: "\u03B8",
      iota: "\u03B9",
      kappa: "\u03BA",
      lambda: "\u03BB",
      mu: "\u03BC",
      nu: "\u03BD",
      xi: "\u03BE",
      omicron: "\u03BF",
      pi: "\u03C0",
      rho: "\u03C1",
      sigmaf: "\u03C2",
      sigma: "\u03C3",
      tau: "\u03C4",
      upsilon: "\u03C5",
      phi: "\u03C6",
      chi: "\u03C7",
      psi: "\u03C8",
      omega: "\u03C9",
      thetasym: "\u03D1",
      upsih: "\u03D2",
      piv: "\u03D6",
      ensp: "\u2002",
      emsp: "\u2003",
      thinsp: "\u2009",
      zwnj: "\u200C",
      zwj: "\u200D",
      lrm: "\u200E",
      rlm: "\u200F",
      ndash: "\u2013",
      mdash: "\u2014",
      lsquo: "\u2018",
      rsquo: "\u2019",
      sbquo: "\u201A",
      ldquo: "\u201C",
      rdquo: "\u201D",
      bdquo: "\u201E",
      dagger: "\u2020",
      Dagger: "\u2021",
      bull: "\u2022",
      hellip: "\u2026",
      permil: "\u2030",
      prime: "\u2032",
      Prime: "\u2033",
      lsaquo: "\u2039",
      rsaquo: "\u203A",
      oline: "\u203E",
      frasl: "\u2044",
      euro: "\u20AC",
      image: "\u2111",
      weierp: "\u2118",
      real: "\u211C",
      trade: "\u2122",
      alefsym: "\u2135",
      larr: "\u2190",
      uarr: "\u2191",
      rarr: "\u2192",
      darr: "\u2193",
      harr: "\u2194",
      crarr: "\u21B5",
      lArr: "\u21D0",
      uArr: "\u21D1",
      rArr: "\u21D2",
      dArr: "\u21D3",
      hArr: "\u21D4",
      forall: "\u2200",
      part: "\u2202",
      exist: "\u2203",
      empty: "\u2205",
      nabla: "\u2207",
      isin: "\u2208",
      notin: "\u2209",
      ni: "\u220B",
      prod: "\u220F",
      sum: "\u2211",
      minus: "\u2212",
      lowast: "\u2217",
      radic: "\u221A",
      prop: "\u221D",
      infin: "\u221E",
      ang: "\u2220",
      and: "\u2227",
      or: "\u2228",
      cap: "\u2229",
      cup: "\u222A",
      int: "\u222B",
      there4: "\u2234",
      sim: "\u223C",
      cong: "\u2245",
      asymp: "\u2248",
      ne: "\u2260",
      equiv: "\u2261",
      le: "\u2264",
      ge: "\u2265",
      sub: "\u2282",
      sup: "\u2283",
      nsub: "\u2284",
      sube: "\u2286",
      supe: "\u2287",
      oplus: "\u2295",
      otimes: "\u2297",
      perp: "\u22A5",
      sdot: "\u22C5",
      lceil: "\u2308",
      rceil: "\u2309",
      lfloor: "\u230A",
      rfloor: "\u230B",
      lang: "\u2329",
      rang: "\u232A",
      loz: "\u25CA",
      spades: "\u2660",
      clubs: "\u2663",
      hearts: "\u2665",
      diams: "\u2666"
    };
    lineBreakG = /\r\n|[\r\n\u2028\u2029]/g;
    skipWhiteSpace = /(?:\s|\/\/.*|\/\*[^]*?\*\/)*/g;
    skipWhiteSpaceAnnexB = /(?:[^\S\n\r\u2028\u2029]|\/\*.*?\*\/)*(?:(?!-->)(?:\s|\/\/.*|\/\*[^]*?\*\/|<!--.*|-->.*)*)?/g;
    skipWhiteSpaceInLine = /(?:[^\S\n\r\u2028\u2029]|\/\/.*|\/\*.*?\*\/)*/g;
    JsxErrorTemplates = {
      AttributeIsEmpty: "JSX attributes must only be assigned a non-empty expression.",
      MissingClosingTagElement: ({
        openingTagName
      }) => `Expected corresponding JSX closing tag for <${openingTagName}>.`,
      MissingClosingTagFragment: "Expected corresponding JSX closing tag for <>.",
      UnexpectedSequenceExpression: "Sequence expressions cannot be directly nested inside JSX. Did you mean to wrap it in parentheses (...)?",
      UnexpectedToken: ({
        unexpected,
        HTMLEntity
      }) => `Unexpected token \`${unexpected}\`. Did you mean \`${HTMLEntity}\` or \`{'${unexpected}'}\`?`,
      UnsupportedJsxValue: "JSX value should be either an expression or a quoted JSX text.",
      UnterminatedJsxContent: "Unterminated JSX contents.",
      UnwrappedAdjacentJSXElements: "Adjacent JSX elements must be wrapped in an enclosing tag. Did you want a JSX fragment <>...</>?"
    };
    JsxErrors = ParseErrorEnum`jsx`(JsxErrorTemplates);
    jsx = (superClass) => class JSXParserMixin extends superClass {
      jsxReadToken() {
        let out = "";
        let chunkStart = this.state.pos;
        for (; ; ) {
          if (this.state.pos >= this.length) {
            throw this.raise(JsxErrors.UnterminatedJsxContent, this.state.startLoc);
          }
          const ch = this.input.charCodeAt(this.state.pos);
          switch (ch) {
            case 60:
            case 123:
              if (this.state.pos === this.state.start) {
                if (ch === 60 && this.state.canStartJSXElement) {
                  ++this.state.pos;
                  this.finishToken(141);
                } else {
                  super.getTokenFromCode(ch);
                }
                return;
              }
              out += this.input.slice(chunkStart, this.state.pos);
              this.finishToken(140, out);
              return;
            case 38:
              out += this.input.slice(chunkStart, this.state.pos);
              out += this.jsxReadEntity();
              chunkStart = this.state.pos;
              break;
            case 62:
            case 125:
              this.raise(JsxErrors.UnexpectedToken, this.state.curPosition(), {
                unexpected: this.input[this.state.pos],
                HTMLEntity: ch === 125 ? "&rbrace;" : "&gt;"
              });
            default:
              if (isNewLine(ch)) {
                out += this.input.slice(chunkStart, this.state.pos);
                out += this.jsxReadNewLine(true);
                chunkStart = this.state.pos;
              } else {
                ++this.state.pos;
              }
          }
        }
      }
      jsxReadNewLine(normalizeCRLF) {
        const ch = this.input.charCodeAt(this.state.pos);
        let out;
        ++this.state.pos;
        if (ch === 13 && this.input.charCodeAt(this.state.pos) === 10) {
          ++this.state.pos;
          out = normalizeCRLF ? "\n" : "\r\n";
        } else {
          out = String.fromCharCode(ch);
        }
        ++this.state.curLine;
        this.state.lineStart = this.state.pos;
        return out;
      }
      jsxReadString(quote) {
        let out = "";
        let chunkStart = ++this.state.pos;
        for (; ; ) {
          if (this.state.pos >= this.length) {
            throw this.raise(Errors.UnterminatedString, this.state.startLoc);
          }
          const ch = this.input.charCodeAt(this.state.pos);
          if (ch === quote) break;
          if (ch === 38) {
            out += this.input.slice(chunkStart, this.state.pos);
            out += this.jsxReadEntity();
            chunkStart = this.state.pos;
          } else if (isNewLine(ch)) {
            out += this.input.slice(chunkStart, this.state.pos);
            out += this.jsxReadNewLine(false);
            chunkStart = this.state.pos;
          } else {
            ++this.state.pos;
          }
        }
        out += this.input.slice(chunkStart, this.state.pos++);
        this.finishToken(133, out);
      }
      jsxReadEntity() {
        const startPos = ++this.state.pos;
        if (this.codePointAtPos(this.state.pos) === 35) {
          ++this.state.pos;
          let radix = 10;
          if (this.codePointAtPos(this.state.pos) === 120) {
            radix = 16;
            ++this.state.pos;
          }
          const codePoint = this.readInt(radix, void 0, false, "bail");
          if (codePoint !== null && codePoint <= 1114111 && this.codePointAtPos(this.state.pos) === 59) {
            ++this.state.pos;
            return String.fromCodePoint(codePoint);
          }
        } else {
          let count = 0;
          let semi = false;
          while (count++ < 10 && this.state.pos < this.length && !(semi = this.codePointAtPos(this.state.pos) === 59)) {
            ++this.state.pos;
          }
          if (semi) {
            const desc = this.input.slice(startPos, this.state.pos);
            const entity = entities[desc];
            ++this.state.pos;
            if (entity) {
              return entity;
            }
          }
        }
        this.state.pos = startPos;
        return "&";
      }
      jsxReadWord() {
        let ch;
        const start = this.state.pos;
        do {
          ch = this.input.charCodeAt(++this.state.pos);
        } while (isIdentifierChar(ch) || ch === 45);
        this.finishToken(139, this.input.slice(start, this.state.pos));
      }
      jsxParseIdentifier() {
        const node = this.startNode();
        if (this.match(139)) {
          node.name = this.state.value;
        } else if (tokenIsKeyword(this.state.type)) {
          node.name = tokenLabelName(this.state.type);
        } else {
          this.unexpected();
        }
        this.next();
        return this.finishNode(node, "JSXIdentifier");
      }
      jsxParseNamespacedName() {
        const startLoc = this.state.startLoc;
        const name = this.jsxParseIdentifier();
        if (!this.eat(10)) return name;
        const node = this.startNodeAt(startLoc);
        node.namespace = name;
        node.name = this.jsxParseIdentifier();
        return this.finishNode(node, "JSXNamespacedName");
      }
      jsxParseElementName() {
        const startLoc = this.state.startLoc;
        let node = this.jsxParseNamespacedName();
        if (node.type === "JSXNamespacedName") {
          return node;
        }
        while (this.eat(12)) {
          const newNode = this.startNodeAt(startLoc);
          newNode.object = node;
          newNode.property = this.jsxParseIdentifier();
          node = this.finishNode(newNode, "JSXMemberExpression");
        }
        return node;
      }
      jsxParseAttributeValue() {
        let node;
        switch (this.state.type) {
          case 2:
            node = this.startNode();
            this.setContext(types.brace);
            this.next();
            node = this.jsxParseExpressionContainer(node, types.j_oTag);
            if (node.expression.type === "JSXEmptyExpression") {
              this.raise(JsxErrors.AttributeIsEmpty, node);
            }
            return node;
          case 141:
          case 133:
            return this.parseExprAtom();
          default:
            throw this.raise(JsxErrors.UnsupportedJsxValue, this.state.startLoc);
        }
      }
      jsxParseEmptyExpression() {
        const node = this.startNodeAt(this.state.lastTokEndLoc);
        return this.finishNodeAt(node, "JSXEmptyExpression", this.state.startLoc);
      }
      jsxParseSpreadChild(node) {
        this.next();
        node.expression = this.parseExpression();
        this.setContext(types.j_expr);
        this.state.canStartJSXElement = true;
        this.expect(4);
        return this.finishNode(node, "JSXSpreadChild");
      }
      jsxParseExpressionContainer(node, previousContext) {
        if (this.match(4)) {
          node.expression = this.jsxParseEmptyExpression();
        } else {
          const expression = this.parseExpression();
          if (expression.type === "SequenceExpression" && !expression.extra?.parenthesized) {
            this.raise(JsxErrors.UnexpectedSequenceExpression, expression.expressions[1]);
          }
          node.expression = expression;
        }
        this.setContext(previousContext);
        this.state.canStartJSXElement = true;
        this.expect(4);
        return this.finishNode(node, "JSXExpressionContainer");
      }
      jsxParseAttribute() {
        if (this.match(2)) {
          const node2 = this.startNode();
          this.setContext(types.brace);
          this.next();
          this.expect(17);
          node2.argument = this.parseMaybeAssignAllowIn();
          this.setContext(types.j_oTag);
          this.state.canStartJSXElement = true;
          this.expect(4);
          return this.finishNode(node2, "JSXSpreadAttribute");
        }
        const node = this.startNode();
        node.name = this.jsxParseNamespacedName();
        node.value = this.eat(25) ? this.jsxParseAttributeValue() : null;
        return this.finishNode(node, "JSXAttribute");
      }
      jsxParseOpeningElementAt(startLoc) {
        if (this.eat(142)) {
          const node2 = this.startNodeAt(startLoc);
          return this.finishNode(node2, "JSXOpeningFragment");
        }
        const node = this.startNodeAt(startLoc);
        node.name = this.jsxParseElementName();
        return this.jsxParseOpeningElementAfterName(node);
      }
      jsxParseOpeningElementAfterName(node) {
        const attributes = [];
        while (!this.match(52) && !this.match(142)) {
          attributes.push(this.jsxParseAttribute());
        }
        node.attributes = attributes;
        node.selfClosing = this.eat(52);
        this.expect(142);
        return this.finishNode(node, "JSXOpeningElement");
      }
      jsxParseClosingElementAt(startLoc) {
        if (this.eat(142)) {
          const node2 = this.startNodeAt(startLoc);
          return this.finishNode(node2, "JSXClosingFragment");
        }
        const node = this.startNodeAt(startLoc);
        node.name = this.jsxParseElementName();
        this.expect(142);
        return this.finishNode(node, "JSXClosingElement");
      }
      jsxParseElementAt(startLoc) {
        const node = this.startNodeAt(startLoc);
        const children = [];
        const openingElement = this.jsxParseOpeningElementAt(startLoc);
        let closingElement = null;
        if (!openingElement.selfClosing) {
          contents: for (; ; ) {
            switch (this.state.type) {
              case 141:
                startLoc = this.state.startLoc;
                this.next();
                if (this.eat(52)) {
                  closingElement = this.jsxParseClosingElementAt(startLoc);
                  break contents;
                }
                children.push(this.jsxParseElementAt(startLoc));
                break;
              case 140:
                children.push(this.parseLiteral(this.state.value, "JSXText"));
                break;
              case 2: {
                const node2 = this.startNode();
                this.setContext(types.brace);
                this.next();
                if (this.match(17)) {
                  children.push(this.jsxParseSpreadChild(node2));
                } else {
                  children.push(this.jsxParseExpressionContainer(node2, types.j_expr));
                }
                break;
              }
              default:
                this.unexpected();
            }
          }
          if (isFragment(openingElement) && !isFragment(closingElement) && closingElement !== null) {
            this.raise(JsxErrors.MissingClosingTagFragment, closingElement);
          } else if (!isFragment(openingElement) && isFragment(closingElement)) {
            this.raise(JsxErrors.MissingClosingTagElement, closingElement, {
              openingTagName: getQualifiedJSXName(openingElement.name)
            });
          } else if (!isFragment(openingElement) && !isFragment(closingElement)) {
            if (getQualifiedJSXName(closingElement.name) !== getQualifiedJSXName(openingElement.name)) {
              this.raise(JsxErrors.MissingClosingTagElement, closingElement, {
                openingTagName: getQualifiedJSXName(openingElement.name)
              });
            }
          }
        }
        if (isFragment(openingElement)) {
          node.openingFragment = openingElement;
          node.closingFragment = closingElement;
        } else {
          node.openingElement = openingElement;
          node.closingElement = closingElement;
        }
        node.children = children;
        if (this.match(43)) {
          throw this.raise(JsxErrors.UnwrappedAdjacentJSXElements, this.state.startLoc);
        }
        return isFragment(openingElement) ? this.finishNode(node, "JSXFragment") : this.finishNode(node, "JSXElement");
      }
      jsxParseElement() {
        const startLoc = this.state.startLoc;
        this.next();
        return this.jsxParseElementAt(startLoc);
      }
      setContext(newContext) {
        const {
          context
        } = this.state;
        context[context.length - 1] = newContext;
      }
      parseExprAtom(refExpressionErrors) {
        if (this.match(141)) {
          return this.jsxParseElement();
        } else if (this.match(43) && this.input.charCodeAt(this.state.pos) !== 33) {
          this.replaceToken(141);
          return this.jsxParseElement();
        } else {
          return super.parseExprAtom(refExpressionErrors);
        }
      }
      skipSpace() {
        const curContext = this.curContext();
        if (!curContext.preserveSpace) super.skipSpace();
      }
      getTokenFromCode(code2) {
        const context = this.curContext();
        if (context === types.j_expr) {
          this.jsxReadToken();
          return;
        }
        if (context === types.j_oTag || context === types.j_cTag) {
          if (isIdentifierStart(code2)) {
            this.jsxReadWord();
            return;
          }
          if (code2 === 62) {
            ++this.state.pos;
            this.finishToken(142);
            return;
          }
          if ((code2 === 34 || code2 === 39) && context === types.j_oTag) {
            this.jsxReadString(code2);
            return;
          }
        }
        if (code2 === 60 && this.state.canStartJSXElement && this.input.charCodeAt(this.state.pos + 1) !== 33) {
          ++this.state.pos;
          this.finishToken(141);
          return;
        }
        super.getTokenFromCode(code2);
      }
      updateContext(prevType) {
        const {
          context,
          type
        } = this.state;
        if (type === 52 && prevType === 141) {
          context.splice(-2, 2, types.j_cTag);
          this.state.canStartJSXElement = false;
        } else if (type === 141) {
          context.push(types.j_oTag);
        } else if (type === 142) {
          const out = context[context.length - 1];
          if (out === types.j_oTag && prevType === 52 || out === types.j_cTag) {
            context.pop();
            this.state.canStartJSXElement = context[context.length - 1] === types.j_expr;
          } else {
            this.setContext(types.j_expr);
            this.state.canStartJSXElement = true;
          }
        } else {
          this.state.canStartJSXElement = tokenComesBeforeExpression(type);
        }
      }
    };
    TypeScriptScope = class extends Scope {
      tsNames = /* @__PURE__ */ new Map();
    };
    TypeScriptScopeHandler = class extends ScopeHandler {
      get inTSNamespace() {
        const scopeStack = this.scopeStack;
        return scopeStack.length >= 2 && scopeStack[scopeStack.length - 1].flags === 0 && (scopeStack[scopeStack.length - 2].flags & 2048) > 0;
      }
      createScope(flags) {
        return new TypeScriptScope(flags);
      }
      declareName(name, bindingType, loc) {
        const scope = this.currentScope();
        let type = scope.tsNames.get(name) || 0;
        if (bindingType & 4096) {
          if (type & 32) {
            this.parser.raise(Errors.VarRedeclaration, loc, {
              identifierName: name
            });
          }
          scope.tsNames.set(name, type | 32);
          this.maybeExportDefined(scope, name);
          return;
        }
        if (bindingType & 1024) {
          this.maybeExportDefined(scope, name);
          scope.tsNames.set(name, type | 16);
          return;
        }
        super.declareName(name, bindingType, loc);
        if (bindingType & 2) {
          if (!(bindingType & 1)) {
            this.checkRedeclarationInScope(scope, name, bindingType, loc);
            this.maybeExportDefined(scope, name);
          }
          type = type | 1;
        }
        if (bindingType & 256) {
          type = type | 2;
        }
        if (bindingType & 512) {
          type = type | 4;
        }
        if (bindingType & 128) {
          type = type | 8;
        }
        if (type) scope.tsNames.set(name, type);
      }
      isRedeclaredInScope(scope, name, bindingType) {
        const type = scope.tsNames.get(name);
        if ((type & 2) > 0) {
          if (bindingType & 256) {
            const isConst = (bindingType & 512) > 0;
            const wasConst = (type & 4) > 0;
            return isConst !== wasConst;
          }
          return true;
        }
        if (bindingType & 128 && (type & 8) > 0) {
          if (scope.names.get(name) & 2) {
            return !!(bindingType & 1);
          } else {
            return false;
          }
        }
        if (bindingType & 2 && (type & 1) > 0) {
          return true;
        }
        return super.isRedeclaredInScope(scope, name, bindingType);
      }
      checkLocalExport(id) {
        const {
          name
        } = id;
        const len = this.scopeStack.length;
        for (let i = len - 1; i >= 0; i--) {
          const scope = this.scopeStack[i];
          const type = scope.tsNames.get(name);
          if (type & (1 | 16 | 32)) {
            return;
          }
        }
        super.checkLocalExport(id);
      }
    };
    BaseParser = class {
      sawUnambiguousESM = false;
      ambiguousScriptDifferentAst = false;
      classHeritageStart = -1;
      noArrowAt = /* @__PURE__ */ new Set();
      sourceToOffsetPos(sourcePos) {
        return sourcePos + this.startIndex;
      }
      offsetToSourcePos(offsetPos) {
        return offsetPos - this.startIndex;
      }
      hasPlugin(pluginConfig) {
        if (typeof pluginConfig === "string") {
          return this.plugins.has(pluginConfig);
        } else {
          const [pluginName, pluginOptions] = pluginConfig;
          if (!this.hasPlugin(pluginName)) {
            return false;
          }
          const actualOptions = this.plugins.get(pluginName);
          for (const key of Object.keys(pluginOptions)) {
            if (actualOptions?.[key] !== pluginOptions[key]) {
              return false;
            }
          }
          return true;
        }
      }
      getPluginOption(plugin, name) {
        return this.plugins.get(plugin)?.[name];
      }
    };
    CommentsParser = class extends BaseParser {
      addComment(comment) {
        if (this.filename) comment.loc.filename = this.filename;
        const {
          commentsLen
        } = this.state;
        if (this.comments.length !== commentsLen) {
          this.comments.length = commentsLen;
        }
        this.comments.push(comment);
        this.state.commentsLen++;
      }
      processComment(node) {
        const {
          commentStack
        } = this.state;
        const commentStackLength = commentStack.length;
        if (commentStackLength === 0) return;
        let i = commentStackLength - 1;
        const lastCommentWS = commentStack[i];
        if (lastCommentWS.start === node.end) {
          lastCommentWS.leadingNode = node;
          i--;
        }
        const nodeStart = node.start;
        for (; i >= 0; i--) {
          const commentWS = commentStack[i];
          const commentEnd = commentWS.end;
          if (commentEnd > nodeStart) {
            commentWS.containingNode = node;
            this.finalizeComment(commentWS);
            commentStack.splice(i, 1);
          } else {
            if (commentEnd === nodeStart) {
              commentWS.trailingNode = node;
            }
            break;
          }
        }
      }
      finalizeComment(commentWS) {
        const {
          comments
        } = commentWS;
        if (commentWS.leadingNode !== null || commentWS.trailingNode !== null) {
          if (commentWS.leadingNode !== null) {
            setTrailingComments(commentWS.leadingNode, comments);
          }
          if (commentWS.trailingNode !== null) {
            setLeadingComments(commentWS.trailingNode, comments);
          }
        } else {
          const node = commentWS.containingNode;
          const commentStart = commentWS.start;
          if (this.input.charCodeAt(this.offsetToSourcePos(commentStart) - 1) === 44) {
            switch (node.type) {
              case "ObjectExpression":
              case "ObjectPattern":
                adjustInnerComments(node, node.properties, commentWS);
                break;
              case "CallExpression":
              case "NewExpression":
              case "OptionalCallExpression":
                adjustInnerComments(node, node.arguments, commentWS);
                break;
              case "ImportExpression":
                adjustInnerComments(node, [node.source, node.options ?? null], commentWS);
                break;
              case "FunctionDeclaration":
              case "FunctionExpression":
              case "ArrowFunctionExpression":
              case "ObjectMethod":
              case "ClassMethod":
              case "ClassPrivateMethod":
              case "TSTypeParameterDeclaration":
                adjustInnerComments(node, node.params, commentWS);
                break;
              case "ArrayExpression":
              case "ArrayPattern":
                adjustInnerComments(node, node.elements, commentWS);
                break;
              case "ExportNamedDeclaration":
              case "ImportDeclaration":
                adjustInnerComments(node, node.specifiers, commentWS);
                break;
              case "ImportNamespaceSpecifier":
              case "ExportNamespaceSpecifier":
                adjustInnerComments(node, node.exportsFilter ?? [], commentWS);
                break;
              case "TSEnumBody":
                adjustInnerComments(node, node.members, commentWS);
                break;
              case "TSInterfaceBody":
                adjustInnerComments(node, node.body, commentWS);
                break;
              default: {
                setInnerComments(node, comments);
              }
            }
          } else {
            setInnerComments(node, comments);
          }
        }
      }
      finalizeRemainingComments() {
        const {
          commentStack
        } = this.state;
        for (let i = commentStack.length - 1; i >= 0; i--) {
          this.finalizeComment(commentStack[i]);
        }
        this.state.commentStack = [];
      }
      resetPreviousNodeTrailingComments(node) {
        const {
          commentStack
        } = this.state;
        const {
          length
        } = commentStack;
        if (length === 0) return;
        const commentWS = commentStack[length - 1];
        if (commentWS.leadingNode === node) {
          commentWS.leadingNode = null;
        }
      }
      replaceNodeInPendingComments(oldNode, newNode) {
        for (const commentWS of this.state.commentStack) {
          if (commentWS.leadingNode === oldNode) commentWS.leadingNode = newNode;
          if (commentWS.trailingNode === oldNode) commentWS.trailingNode = newNode;
        }
      }
      takeSurroundingComments(node, start, end) {
        const {
          commentStack
        } = this.state;
        const commentStackLength = commentStack.length;
        if (commentStackLength === 0) return;
        let i = commentStackLength - 1;
        for (; i >= 0; i--) {
          const commentWS = commentStack[i];
          const commentEnd = commentWS.end;
          const commentStart = commentWS.start;
          if (commentStart === end) {
            commentWS.leadingNode = node;
          } else if (commentEnd === start) {
            commentWS.trailingNode = node;
          } else if (commentEnd < start) {
            break;
          }
        }
      }
    };
    State = class _State {
      flags = 1024;
      get strict() {
        return (this.flags & 1) > 0;
      }
      set strict(v) {
        if (v) this.flags |= 1;
        else this.flags &= -2;
      }
      startIndex;
      curLine;
      lineStart;
      startLoc;
      endLoc;
      init({
        strictMode,
        sourceType,
        startIndex,
        startLine,
        startColumn
      }) {
        this.strict = strictMode === false ? false : strictMode === true ? true : sourceType === "module";
        this.startIndex = startIndex;
        this.curLine = startLine;
        this.lineStart = -startColumn;
        this.startLoc = this.endLoc = new Position(startLine, startColumn, startIndex);
      }
      errors = [];
      noArrowParamsConversionAt = [];
      tsArrowReturnTypeRestrictionAt = -1;
      regExpAllowedAt = -1;
      get canStartArrow() {
        return (this.flags & 2) > 0;
      }
      set canStartArrow(v) {
        if (v) this.flags |= 2;
        else this.flags &= -3;
      }
      get inType() {
        return (this.flags & 4) > 0;
      }
      set inType(v) {
        if (v) this.flags |= 4;
        else this.flags &= -5;
      }
      get noAnonFunctionType() {
        return (this.flags & 8) > 0;
      }
      set noAnonFunctionType(v) {
        if (v) this.flags |= 8;
        else this.flags &= -9;
      }
      get hasFlowComment() {
        return (this.flags & 16) > 0;
      }
      set hasFlowComment(v) {
        if (v) this.flags |= 16;
        else this.flags &= -17;
      }
      get isAmbientContext() {
        return (this.flags & 32) > 0;
      }
      set isAmbientContext(v) {
        if (v) this.flags |= 32;
        else this.flags &= -33;
      }
      get inAbstractClass() {
        return (this.flags & 64) > 0;
      }
      set inAbstractClass(v) {
        if (v) this.flags |= 64;
        else this.flags &= -65;
      }
      get inDisallowConditionalTypesContext() {
        return (this.flags & 128) > 0;
      }
      set inDisallowConditionalTypesContext(v) {
        if (v) this.flags |= 128;
        else this.flags &= -129;
      }
      get inHackPipelineBody() {
        return (this.flags & 256) > 0;
      }
      set inHackPipelineBody(v) {
        if (v) this.flags |= 256;
        else this.flags &= -257;
      }
      get seenTopicReference() {
        return (this.flags & 512) > 0;
      }
      set seenTopicReference(v) {
        if (v) this.flags |= 512;
        else this.flags &= -513;
      }
      labels = [];
      commentsLen = 0;
      commentStack = [];
      pos = 0;
      type = 138;
      value = null;
      start = 0;
      end = 0;
      lastTokEndLoc = null;
      lastTokStartLoc = null;
      context = [types.brace];
      get canStartJSXElement() {
        return (this.flags & 1024) > 0;
      }
      set canStartJSXElement(v) {
        if (v) this.flags |= 1024;
        else this.flags &= -1025;
      }
      get containsEsc() {
        return (this.flags & 2048) > 0;
      }
      set containsEsc(v) {
        if (v) this.flags |= 2048;
        else this.flags &= -2049;
      }
      firstInvalidTemplateEscapePos = null;
      get hasTopLevelAwait() {
        return (this.flags & 4096) > 0;
      }
      set hasTopLevelAwait(v) {
        if (v) this.flags |= 4096;
        else this.flags &= -4097;
      }
      get tsArrowReturnTypeAllowed() {
        return (this.flags & 8192) > 0;
      }
      set tsArrowReturnTypeAllowed(v) {
        if (v) this.flags |= 8192;
        else this.flags &= -8193;
      }
      get tsGenericArrowParams() {
        return (this.flags & 16384) > 0;
      }
      set tsGenericArrowParams(v) {
        if (v) this.flags |= 16384;
        else this.flags &= -16385;
      }
      strictErrors = /* @__PURE__ */ new Map();
      tokensLength = 0;
      curPosition() {
        return new Position(this.curLine, this.pos - this.lineStart, this.pos + this.startIndex);
      }
      clone() {
        const state = new _State();
        state.flags = this.flags;
        state.startIndex = this.startIndex;
        state.curLine = this.curLine;
        state.lineStart = this.lineStart;
        state.startLoc = this.startLoc;
        state.endLoc = this.endLoc;
        state.errors = this.errors.slice();
        state.noArrowParamsConversionAt = this.noArrowParamsConversionAt.slice();
        state.tsArrowReturnTypeRestrictionAt = this.tsArrowReturnTypeRestrictionAt;
        state.regExpAllowedAt = this.regExpAllowedAt;
        state.labels = this.labels.slice();
        state.commentsLen = this.commentsLen;
        state.commentStack = this.commentStack.slice();
        state.pos = this.pos;
        state.type = this.type;
        state.value = this.value;
        state.start = this.start;
        state.end = this.end;
        state.lastTokEndLoc = this.lastTokEndLoc;
        state.lastTokStartLoc = this.lastTokStartLoc;
        state.context = this.context.slice();
        state.firstInvalidTemplateEscapePos = this.firstInvalidTemplateEscapePos;
        state.strictErrors = this.strictErrors;
        state.tokensLength = this.tokensLength;
        return state;
      }
    };
    _isDigit = function isDigit(code2) {
      return code2 >= 48 && code2 <= 57;
    };
    forbiddenNumericSeparatorSiblings = {
      decBinOct: /* @__PURE__ */ new Set([46, 66, 69, 79, 95, 98, 101, 111, 43, 45]),
      hex: /* @__PURE__ */ new Set([46, 88, 95, 120])
    };
    isAllowedNumericSeparatorSibling = {
      bin: (ch) => ch === 48 || ch === 49,
      oct: (ch) => ch >= 48 && ch <= 55,
      dec: (ch) => ch >= 48 && ch <= 57,
      hex: (ch) => ch >= 48 && ch <= 57 || ch >= 65 && ch <= 70 || ch >= 97 && ch <= 102
    };
    VALID_REGEX_FLAGS = /* @__PURE__ */ new Set([103, 109, 115, 105, 121, 117, 100, 118]);
    Token = class {
      constructor(state) {
        const startIndex = state.startIndex || 0;
        this.type = state.type;
        this.value = state.value;
        this.start = startIndex + state.start;
        this.end = startIndex + state.end;
        this.loc = new SourceLocation(state.startLoc, state.endLoc);
      }
    };
    asciiIdentifierChar = new Uint8Array(128);
    for (let i = 0; i < 128; i++) {
      asciiIdentifierChar[i] = isIdentifierChar(i) ? 1 : 0;
    }
    keywordBuckets = [];
    maxKeywordLength = 0;
    keywords$1.forEach((type, word) => {
      const index = word.length << 7 | word.charCodeAt(0);
      (keywordBuckets[index] ??= []).push(word, type);
      if (word.length > maxKeywordLength) maxKeywordLength = word.length;
    });
    Tokenizer = class extends CommentsParser {
      isLookahead;
      tokens = [];
      constructor(options, input) {
        super();
        this.state = new State();
        this.state.init(options);
        this.input = input;
        this.length = input.length;
        this.comments = [];
        this.isLookahead = false;
        if (!locDataCache || locDataCache.length < (this.length + 1) * 2) {
          locDataCache = new Uint32Array((this.length + 1) * 2);
        }
        this.locData = locDataCache;
      }
      setLoc(loc) {
        const dataIndex = this.offsetToSourcePos(loc.index);
        this.locData[dataIndex * 2] = loc.line;
        this.locData[dataIndex * 2 + 1] = loc.column;
      }
      getLoc(locIndex) {
        const dataIndex = this.offsetToSourcePos(locIndex);
        const loc = new Position(this.locData[dataIndex * 2], this.locData[dataIndex * 2 + 1], locIndex);
        return loc;
      }
      pushToken(token) {
        this.tokens.length = this.state.tokensLength;
        this.tokens.push(token);
        ++this.state.tokensLength;
      }
      next() {
        this.checkKeywordEscapes();
        if (this.optionFlags & 512) {
          this.pushToken(new Token(this.state));
        }
        this.state.lastTokEndLoc = this.state.endLoc;
        this.state.lastTokStartLoc = this.state.startLoc;
        this.nextToken();
      }
      eat(type) {
        if (this.match(type)) {
          this.next();
          return true;
        } else {
          return false;
        }
      }
      match(type) {
        return this.state.type === type;
      }
      createLookaheadState(state) {
        return {
          pos: state.pos,
          value: null,
          type: state.type,
          start: state.start,
          end: state.end,
          context: [this.curContext()],
          inType: state.inType,
          strict: state.strict,
          startLoc: state.startLoc,
          lastTokEndLoc: state.lastTokEndLoc,
          curLine: state.curLine,
          lineStart: state.lineStart,
          curPosition: state.curPosition
        };
      }
      lookahead() {
        const old = this.state;
        this.state = this.createLookaheadState(old);
        this.isLookahead = true;
        this.nextToken();
        this.isLookahead = false;
        const curr = this.state;
        this.state = old;
        return curr;
      }
      nextTokenStart() {
        return this.nextTokenStartSince(this.state.pos);
      }
      nextTokenStartSince(pos) {
        const skipWhiteSpaceRe = this.inModule || !(this.optionFlags & 16384) ? skipWhiteSpace : skipWhiteSpaceAnnexB;
        skipWhiteSpaceRe.lastIndex = pos;
        return skipWhiteSpaceRe.test(this.input) ? skipWhiteSpaceRe.lastIndex : pos;
      }
      lookaheadCharCode() {
        return this.lookaheadCharCodeSince(this.state.pos);
      }
      lookaheadCharCodeSince(pos) {
        return this.input.charCodeAt(this.nextTokenStartSince(pos));
      }
      nextTokenInLineStart() {
        return this.nextTokenInLineStartSince(this.state.pos);
      }
      nextTokenInLineStartSince(pos) {
        skipWhiteSpaceInLine.lastIndex = pos;
        return skipWhiteSpaceInLine.test(this.input) ? skipWhiteSpaceInLine.lastIndex : pos;
      }
      lookaheadInLineCharCode() {
        return this.input.charCodeAt(this.nextTokenInLineStart());
      }
      codePointAtPos(pos) {
        let cp = this.input.charCodeAt(pos);
        if ((cp & 64512) === 55296 && ++pos < this.input.length) {
          const trail = this.input.charCodeAt(pos);
          if ((trail & 64512) === 56320) {
            cp = 65536 + ((cp & 1023) << 10) + (trail & 1023);
          }
        }
        return cp;
      }
      setStrict(strict) {
        this.state.strict = strict;
        if (strict) {
          this.state.strictErrors.forEach(([toParseError, at]) => this.raise(toParseError, at));
          this.state.strictErrors.clear();
        }
      }
      curContext() {
        return this.state.context[this.state.context.length - 1];
      }
      nextToken() {
        this.skipSpace();
        this.state.start = this.state.pos;
        if (!this.isLookahead) this.state.startLoc = this.state.curPosition();
        if (this.state.pos >= this.length) {
          this.finishToken(138);
          return;
        }
        this.getTokenFromCode(this.codePointAtPos(this.state.pos));
      }
      skipBlockComment(commentEnd) {
        let startLoc;
        if (!this.isLookahead) startLoc = this.state.curPosition();
        const start = this.state.pos;
        const end = this.input.indexOf(commentEnd, start + 2);
        if (end === -1) {
          throw this.raise(Errors.UnterminatedComment, this.state.curPosition());
        }
        this.state.pos = end + commentEnd.length;
        lineBreakG.lastIndex = start + 2;
        while (lineBreakG.test(this.input) && lineBreakG.lastIndex <= end) {
          ++this.state.curLine;
          this.state.lineStart = lineBreakG.lastIndex;
        }
        if (this.isLookahead) return;
        const comment = {
          type: "CommentBlock",
          value: this.input.slice(start + 2, end),
          start: this.sourceToOffsetPos(start),
          end: this.sourceToOffsetPos(end + commentEnd.length),
          loc: new SourceLocation(startLoc, this.state.curPosition())
        };
        if (this.optionFlags & 512) this.pushToken(comment);
        return comment;
      }
      skipLineComment(startSkip) {
        const start = this.state.pos;
        let startLoc;
        if (!this.isLookahead) startLoc = this.state.curPosition();
        let ch = this.input.charCodeAt(this.state.pos += startSkip);
        if (this.state.pos < this.length) {
          while (!isNewLine(ch) && ++this.state.pos < this.length) {
            ch = this.input.charCodeAt(this.state.pos);
          }
        }
        if (this.isLookahead) return;
        const end = this.state.pos;
        const value = this.input.slice(start + startSkip, end);
        const comment = {
          type: "CommentLine",
          value,
          start: this.sourceToOffsetPos(start),
          end: this.sourceToOffsetPos(end),
          loc: new SourceLocation(startLoc, this.state.curPosition())
        };
        if (this.optionFlags & 512) this.pushToken(comment);
        return comment;
      }
      skipSpace() {
        const spaceStart = this.state.pos;
        const attachComment = (this.optionFlags & 8192) > 0;
        let comments;
        const {
          input,
          length
        } = this;
        let pos = spaceStart;
        loop: while (pos < length) {
          const ch = input.charCodeAt(pos);
          switch (ch) {
            case 32:
            case 160:
            case 9:
              ++pos;
              break;
            case 13:
              if (input.charCodeAt(pos + 1) === 10) {
                ++pos;
              }
            case 10:
            case 8232:
            case 8233:
              ++pos;
              ++this.state.curLine;
              this.state.lineStart = pos;
              break;
            case 47:
              switch (input.charCodeAt(pos + 1)) {
                case 42: {
                  this.state.pos = pos;
                  const comment = this.skipBlockComment("*/");
                  pos = this.state.pos;
                  if (comment !== void 0) {
                    this.addComment(comment);
                    if (attachComment) {
                      (comments ??= []).push(comment);
                    }
                  }
                  break;
                }
                case 47: {
                  this.state.pos = pos;
                  const comment = this.skipLineComment(2);
                  pos = this.state.pos;
                  if (comment !== void 0) {
                    this.addComment(comment);
                    if (attachComment) {
                      (comments ??= []).push(comment);
                    }
                  }
                  break;
                }
                default:
                  break loop;
              }
              break;
            default:
              if (isWhitespace(ch)) {
                ++pos;
              } else if (ch === 45 && !this.inModule && this.optionFlags & 16384) {
                if (input.charCodeAt(pos + 1) === 45 && input.charCodeAt(pos + 2) === 62 && (spaceStart === 0 || this.state.lineStart > spaceStart)) {
                  this.state.pos = pos;
                  const comment = this.skipLineComment(3);
                  pos = this.state.pos;
                  if (comment !== void 0) {
                    this.addComment(comment);
                    if (attachComment) {
                      (comments ??= []).push(comment);
                    }
                  }
                } else {
                  break loop;
                }
              } else if (ch === 60 && !this.inModule && this.optionFlags & 16384) {
                if (input.charCodeAt(pos + 1) === 33 && input.charCodeAt(pos + 2) === 45 && input.charCodeAt(pos + 3) === 45) {
                  this.state.pos = pos;
                  const comment = this.skipLineComment(4);
                  pos = this.state.pos;
                  if (comment !== void 0) {
                    this.addComment(comment);
                    if (attachComment) {
                      (comments ??= []).push(comment);
                    }
                  }
                } else {
                  break loop;
                }
              } else {
                break loop;
              }
          }
        }
        this.state.pos = pos;
        if (comments?.length) {
          const end = this.state.pos;
          const commentWhitespace = {
            start: this.sourceToOffsetPos(spaceStart),
            end: this.sourceToOffsetPos(end),
            comments,
            leadingNode: null,
            trailingNode: null,
            containingNode: null
          };
          this.state.commentStack.push(commentWhitespace);
        }
      }
      finishToken(type, val) {
        this.state.end = this.state.pos;
        this.state.endLoc = this.state.curPosition();
        const prevType = this.state.type;
        this.state.type = type;
        this.state.value = val;
        if (!this.isLookahead) {
          this.updateContext(prevType);
        }
      }
      replaceToken(type) {
        this.state.type = type;
        this.updateContext();
      }
      readToken_numberSign() {
        if (this.state.pos === 0 && this.readToken_interpreter()) {
          return;
        }
        const nextPos = this.state.pos + 1;
        const next = this.codePointAtPos(nextPos);
        if (next >= 48 && next <= 57) {
          throw this.raise(Errors.UnexpectedDigitAfterHash, this.state.curPosition());
        }
        if (isIdentifierStart(next)) {
          ++this.state.pos;
          this.finishToken(137, this.readWord1(next));
        } else if (next === 92) {
          ++this.state.pos;
          this.finishToken(137, this.readWord1());
        } else {
          this.finishOp(23, 1);
        }
      }
      readToken_dot() {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (next >= 48 && next <= 57) {
          this.readNumber(true);
          return;
        }
        if (next === 46 && this.input.charCodeAt(this.state.pos + 2) === 46) {
          this.state.pos += 3;
          this.finishToken(17);
        } else {
          ++this.state.pos;
          this.finishToken(12);
        }
      }
      readToken_slash() {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (next === 61) {
          this.finishOp(27, 2);
        } else {
          this.finishOp(52, 1);
        }
      }
      readToken_interpreter() {
        if (this.state.pos !== 0 || this.length < 2) return false;
        let ch = this.input.charCodeAt(this.state.pos + 1);
        if (ch !== 33) return false;
        const start = this.state.pos;
        this.state.pos += 1;
        while (!isNewLine(ch) && ++this.state.pos < this.length) {
          ch = this.input.charCodeAt(this.state.pos);
        }
        const value = this.input.slice(start + 2, this.state.pos);
        this.finishToken(24, value);
        return true;
      }
      readToken_mult_modulo(code2) {
        let type = code2 === 42 ? 51 : 50;
        let width = 1;
        let next = this.input.charCodeAt(this.state.pos + 1);
        if (code2 === 42 && next === 42) {
          width++;
          next = this.input.charCodeAt(this.state.pos + 2);
          type = 53;
        }
        if (next === 61 && !this.state.inType) {
          width++;
          type = code2 === 37 ? 29 : 26;
        }
        this.finishOp(type, width);
      }
      readToken_pipe_amp(code2) {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (next === code2) {
          if (this.input.charCodeAt(this.state.pos + 2) === 61) {
            this.finishOp(26, 3);
          } else {
            this.finishOp(code2 === 124 ? 37 : 38, 2);
          }
          return;
        }
        if (code2 === 124) {
          if (next === 62) {
            this.finishOp(35, 2);
            return;
          }
        }
        if (next === 61) {
          this.finishOp(26, 2);
          return;
        }
        this.finishOp(code2 === 124 ? 39 : 41, 1);
      }
      readToken_caret() {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (next === 61 && !this.state.inType) {
          this.finishOp(28, 2);
        } else if (next === 94 && this.hasPlugin(["pipelineOperator", {
          proposal: "hack",
          topicToken: "^^"
        }])) {
          this.finishOp(33, 2);
          const lookaheadCh = this.input.codePointAt(this.state.pos);
          if (lookaheadCh === 94) {
            this.unexpected();
          }
        } else {
          this.finishOp(40, 1);
        }
      }
      readToken_atSign() {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (next === 64 && this.hasPlugin(["pipelineOperator", {
          proposal: "hack",
          topicToken: "@@"
        }])) {
          this.finishOp(34, 2);
        } else {
          this.finishOp(22, 1);
        }
      }
      readToken_plus_min(code2) {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (next === code2) {
          this.finishOp(30, 2);
          return;
        }
        if (next === 61) {
          this.finishOp(26, 2);
        } else {
          this.finishOp(49, 1);
        }
      }
      readToken_lt() {
        const {
          pos
        } = this.state;
        const next = this.input.charCodeAt(pos + 1);
        if (next === 60) {
          if (this.input.charCodeAt(pos + 2) === 61) {
            this.finishOp(26, 3);
            return;
          }
          this.finishOp(47, 2);
          return;
        }
        if (next === 61) {
          this.finishOp(45, 2);
          return;
        }
        this.finishOp(43, 1);
      }
      readToken_gt() {
        const {
          pos
        } = this.state;
        const next = this.input.charCodeAt(pos + 1);
        if (next === 62) {
          const size = this.input.charCodeAt(pos + 2) === 62 ? 3 : 2;
          if (this.input.charCodeAt(pos + size) === 61) {
            this.finishOp(26, size + 1);
            return;
          }
          this.finishOp(48, size);
          return;
        }
        if (next === 61) {
          this.finishOp(45, 2);
          return;
        }
        this.finishOp(44, 1);
      }
      readToken_eq_excl(code2) {
        const next = this.input.charCodeAt(this.state.pos + 1);
        if (next === 61) {
          this.finishOp(42, this.input.charCodeAt(this.state.pos + 2) === 61 ? 3 : 2);
          return;
        }
        if (code2 === 61 && next === 62) {
          this.state.pos += 2;
          this.finishToken(15);
          return;
        }
        this.finishOp(code2 === 61 ? 25 : 31, 1);
      }
      readToken_question() {
        const next = this.input.charCodeAt(this.state.pos + 1);
        const next2 = this.input.charCodeAt(this.state.pos + 2);
        if (next === 63) {
          if (next2 === 61) {
            this.finishOp(26, 3);
          } else {
            this.finishOp(36, 2);
          }
        } else if (next === 46 && !(next2 >= 48 && next2 <= 57)) {
          this.state.pos += 2;
          this.finishToken(14);
        } else {
          ++this.state.pos;
          this.finishToken(13);
        }
      }
      getTokenFromCode(code2) {
        switch (code2) {
          case 46:
            this.readToken_dot();
            return;
          case 40:
            ++this.state.pos;
            this.finishToken(6);
            return;
          case 41:
            ++this.state.pos;
            this.finishToken(7);
            return;
          case 59:
            ++this.state.pos;
            this.finishToken(9);
            return;
          case 44:
            ++this.state.pos;
            this.finishToken(8);
            return;
          case 91:
            ++this.state.pos;
            this.finishToken(0);
            return;
          case 93:
            ++this.state.pos;
            this.finishToken(1);
            return;
          case 123:
            ++this.state.pos;
            this.finishToken(2);
            return;
          case 125:
            ++this.state.pos;
            this.finishToken(4);
            return;
          case 58:
            if (this.hasPlugin("functionBind") && this.input.charCodeAt(this.state.pos + 1) === 58) {
              this.finishOp(11, 2);
            } else {
              ++this.state.pos;
              this.finishToken(10);
            }
            return;
          case 63:
            this.readToken_question();
            return;
          case 96:
            this.readTemplateToken();
            return;
          case 48: {
            const next = this.input.charCodeAt(this.state.pos + 1);
            if (next === 120 || next === 88) {
              this.readRadixNumber(16);
              return;
            }
            if (next === 111 || next === 79) {
              this.readRadixNumber(8);
              return;
            }
            if (next === 98 || next === 66) {
              this.readRadixNumber(2);
              return;
            }
          }
          case 49:
          case 50:
          case 51:
          case 52:
          case 53:
          case 54:
          case 55:
          case 56:
          case 57:
            this.readNumber(false);
            return;
          case 34:
          case 39:
            this.readString(code2);
            return;
          case 47:
            this.readToken_slash();
            return;
          case 37:
          case 42:
            this.readToken_mult_modulo(code2);
            return;
          case 124:
          case 38:
            this.readToken_pipe_amp(code2);
            return;
          case 94:
            this.readToken_caret();
            return;
          case 43:
          case 45:
            this.readToken_plus_min(code2);
            return;
          case 60:
            this.readToken_lt();
            return;
          case 62:
            this.readToken_gt();
            return;
          case 61:
          case 33:
            this.readToken_eq_excl(code2);
            return;
          case 126:
            this.finishOp(32, 1);
            return;
          case 64:
            this.readToken_atSign();
            return;
          case 35:
            this.readToken_numberSign();
            return;
          case 92:
            this.readWord();
            return;
          default:
            if (isIdentifierStart(code2)) {
              this.readWord(code2);
              return;
            }
        }
        throw this.raise(Errors.InvalidOrUnexpectedToken, this.state.curPosition(), {
          unexpected: String.fromCodePoint(code2)
        });
      }
      finishOp(type, size) {
        const str = this.input.slice(this.state.pos, this.state.pos + size);
        this.state.pos += size;
        this.finishToken(type, str);
      }
      readRegexp() {
        const startLoc = this.state.startLoc;
        const start = this.state.start + 1;
        let escaped, inClass;
        let {
          pos
        } = this.state;
        for (; ; ++pos) {
          if (pos >= this.length) {
            throw this.raise(Errors.UnterminatedRegExp, createPositionWithColumnOffset(startLoc, 1));
          }
          const ch = this.input.charCodeAt(pos);
          if (isNewLine(ch)) {
            throw this.raise(Errors.UnterminatedRegExp, createPositionWithColumnOffset(startLoc, 1));
          }
          if (escaped) {
            escaped = false;
          } else {
            if (ch === 91) {
              inClass = true;
            } else if (ch === 93 && inClass) {
              inClass = false;
            } else if (ch === 47 && !inClass) {
              break;
            }
            escaped = ch === 92;
          }
        }
        const content = this.input.slice(start, pos);
        ++pos;
        let mods = "";
        const nextPos = () => createPositionWithColumnOffset(startLoc, pos + 2 - start);
        while (pos < this.length) {
          const cp = this.codePointAtPos(pos);
          const char = String.fromCharCode(cp);
          if (VALID_REGEX_FLAGS.has(cp)) {
            if (cp === 118) {
              if (mods.includes("u")) {
                this.raise(Errors.IncompatibleRegExpUVFlags, nextPos());
              }
            } else if (cp === 117) {
              if (mods.includes("v")) {
                this.raise(Errors.IncompatibleRegExpUVFlags, nextPos());
              }
            }
            if (mods.includes(char)) {
              this.raise(Errors.DuplicateRegExpFlags, nextPos());
            }
          } else if (isIdentifierChar(cp) || cp === 92) {
            this.raise(Errors.MalformedRegExpFlags, nextPos());
          } else {
            break;
          }
          ++pos;
          mods += char;
        }
        this.state.pos = pos;
        this.finishToken(136, {
          pattern: content,
          flags: mods
        });
      }
      readInt(radix, len, forceLen = false, allowNumSeparator = true) {
        const {
          n,
          pos
        } = readInt(this.input, this.state.pos, this.state.lineStart, this.state.curLine, radix, len, forceLen, allowNumSeparator, this.errorHandlers_readInt, false);
        this.state.pos = pos;
        return n;
      }
      readLiteralInt(radix) {
        let pos = this.state.pos;
        let val = 0;
        let code2;
        for (; ; ) {
          code2 = this.input.charCodeAt(pos);
          let digit;
          if (code2 >= 48 && code2 <= 57) {
            digit = code2 - 48;
          } else {
            digit = (code2 | 32) - 97;
            if (digit < 0 || digit > 5) break;
            digit += 10;
          }
          if (digit >= radix) break;
          val = val * radix + digit;
          ++pos;
        }
        if (code2 === 95 || code2 >= 48 && code2 <= 57) {
          return this.readInt(radix);
        }
        if (pos === this.state.pos) return null;
        this.state.pos = pos;
        return val;
      }
      readRadixNumber(radix) {
        const start = this.state.pos;
        const startLoc = this.state.curPosition();
        this.state.pos += 2;
        let val = this.readLiteralInt(radix);
        const end = this.state.pos;
        if (val == null) {
          this.raise(Errors.InvalidDigit, createPositionWithColumnOffset(startLoc, 2), {
            radix
          });
        }
        const isBigInt = this.input.charCodeAt(this.state.pos) === 110;
        if (isBigInt) ++this.state.pos;
        if (isIdentifierStart(this.codePointAtPos(this.state.pos))) {
          throw this.raise(Errors.NumberIdentifier, this.state.curPosition());
        }
        if (isBigInt || val !== null && val > Number.MAX_SAFE_INTEGER) {
          const str = this.input.slice(start, end).replaceAll("_", "");
          if (isBigInt) {
            this.finishToken(135, str);
            return;
          }
          val = Number(radix !== 16 && this.optionFlags & 4096 ? str.replace(radix === 2 ? /[2-9]/g : /[89]/g, "0") : str);
        }
        this.finishToken(134, val);
      }
      readNumber(startsWithDot) {
        const start = this.state.pos;
        const startLoc = this.state.curPosition();
        let isFloat = false;
        let isOctal = false;
        const integerValue = startsWithDot ? 0 : this.readLiteralInt(10);
        const hasLeadingZero = this.state.pos - start >= 2 && this.input.charCodeAt(start) === 48;
        if (hasLeadingZero) {
          const integer = this.input.slice(start, this.state.pos);
          this.recordStrictModeErrors(Errors.StrictOctalLiteral, startLoc);
          if (!this.state.strict) {
            const underscorePos = integer.indexOf("_");
            if (underscorePos > 0) {
              this.raise(Errors.ZeroDigitNumericSeparator, createPositionWithColumnOffset(startLoc, underscorePos));
            }
          }
          isOctal = !/[89]/.test(integer);
        }
        let next = this.input.charCodeAt(this.state.pos);
        if (next === 46 && !isOctal) {
          ++this.state.pos;
          this.readLiteralInt(10);
          isFloat = true;
          next = this.input.charCodeAt(this.state.pos);
        }
        if ((next === 69 || next === 101) && !isOctal) {
          next = this.input.charCodeAt(++this.state.pos);
          if (next === 43 || next === 45) {
            ++this.state.pos;
          }
          if (this.readLiteralInt(10) === null) {
            this.raise(Errors.InvalidOrMissingExponent, startLoc);
          }
          isFloat = true;
          next = this.input.charCodeAt(this.state.pos);
        }
        const end = this.state.pos;
        const isBigInt = next === 110;
        if (isBigInt) {
          if (isFloat || hasLeadingZero) {
            this.raise(Errors.InvalidBigIntLiteral, startLoc);
          }
          ++this.state.pos;
        }
        if (isIdentifierStart(this.codePointAtPos(this.state.pos))) {
          throw this.raise(Errors.NumberIdentifier, this.state.curPosition());
        }
        if (!isFloat && !isBigInt && !hasLeadingZero && integerValue <= Number.MAX_SAFE_INTEGER) {
          this.finishToken(134, integerValue);
          return;
        }
        const str = this.input.slice(start, end).replaceAll("_", "");
        if (isBigInt) {
          this.finishToken(135, str);
          return;
        }
        const val = isOctal ? parseInt(str, 8) : parseFloat(str);
        this.finishToken(134, val);
      }
      readCodePoint(throwOnInvalid) {
        const {
          code: code2,
          pos
        } = readCodePoint(this.input, this.state.pos, this.state.lineStart, this.state.curLine, throwOnInvalid, this.errorHandlers_readCodePoint);
        this.state.pos = pos;
        return code2;
      }
      readString(quote) {
        const {
          str,
          pos,
          curLine,
          lineStart: lineStart2
        } = readStringContents(quote === 34 ? "double" : "single", this.input, this.state.pos + 1, this.state.lineStart, this.state.curLine, this.errorHandlers_readStringContents_string);
        this.state.pos = pos + 1;
        this.state.lineStart = lineStart2;
        this.state.curLine = curLine;
        this.finishToken(133, str);
      }
      readTemplateContinuation() {
        if (!this.match(4)) {
          this.unexpected(null, 4);
        }
        this.state.pos--;
        this.readTemplateToken();
      }
      readTemplateToken() {
        const opening = this.input[this.state.pos];
        const {
          str,
          firstInvalidLoc,
          pos,
          curLine,
          lineStart: lineStart2
        } = readStringContents("template", this.input, this.state.pos + 1, this.state.lineStart, this.state.curLine, this.errorHandlers_readStringContents_template);
        this.state.pos = pos + 1;
        this.state.lineStart = lineStart2;
        this.state.curLine = curLine;
        if (firstInvalidLoc) {
          this.state.firstInvalidTemplateEscapePos = new Position(firstInvalidLoc.curLine, firstInvalidLoc.pos - firstInvalidLoc.lineStart, this.sourceToOffsetPos(firstInvalidLoc.pos));
        }
        if (this.input.codePointAt(pos) === 96) {
          this.finishToken(20, firstInvalidLoc ? null : opening + str + "`");
        } else {
          this.state.pos++;
          this.finishToken(21, firstInvalidLoc ? null : opening + str + "${");
        }
      }
      recordStrictModeErrors(toParseError, at) {
        if (this.isLookahead) return;
        const index = at.index;
        if (this.state.strict && !this.state.strictErrors.has(index)) {
          this.raise(toParseError, at);
        } else {
          this.state.strictErrors.set(index, [toParseError, at]);
        }
      }
      readWord1(firstCode) {
        this.state.containsEsc = false;
        let word = "";
        const start = this.state.pos;
        let chunkStart = start;
        const {
          input,
          length
        } = this;
        let pos = start;
        if (firstCode !== void 0) {
          pos += firstCode <= 65535 ? 1 : 2;
        }
        while (pos < length) {
          let ch = input.charCodeAt(pos);
          if (ch < 128) {
            if (asciiIdentifierChar[ch] === 1) {
              ++pos;
              continue;
            }
            if (ch !== 92) break;
            this.state.containsEsc = true;
            word += input.slice(chunkStart, pos);
            this.state.pos = pos;
            const escStart = this.state.curPosition();
            const identifierCheck = pos === start ? isIdentifierStart : isIdentifierChar;
            if (input.charCodeAt(++this.state.pos) !== 117) {
              this.raise(Errors.MissingUnicodeEscape, this.state.curPosition());
              chunkStart = this.state.pos - 1;
              pos = this.state.pos;
              continue;
            }
            ++this.state.pos;
            const esc2 = this.readCodePoint(true);
            if (esc2 !== null) {
              if (!identifierCheck(esc2)) {
                this.raise(Errors.EscapedCharNotAnIdentifier, escStart);
              }
              word += String.fromCodePoint(esc2);
            }
            chunkStart = pos = this.state.pos;
          } else {
            if ((ch & 64512) === 55296 && pos + 1 < length) {
              const trail = input.charCodeAt(pos + 1);
              if ((trail & 64512) === 56320) {
                ch = 65536 + ((ch & 1023) << 10) + (trail & 1023);
              }
            }
            if (isIdentifierChar(ch)) {
              pos += ch <= 65535 ? 1 : 2;
            } else {
              break;
            }
          }
        }
        this.state.pos = pos;
        return word + input.slice(chunkStart, pos);
      }
      readWord(firstCode) {
        const word = this.readWord1(firstCode);
        const type = lookupKeyword(word, firstCode === void 0 ? word.charCodeAt(0) : firstCode);
        if (type !== void 0) {
          this.finishToken(type, tokenLabelName(type));
        } else {
          this.finishToken(131, word);
        }
      }
      checkKeywordEscapes() {
        const {
          type
        } = this.state;
        if (tokenIsKeyword(type) && this.state.containsEsc) {
          this.raise(Errors.InvalidEscapedReservedWord, this.state.startLoc, {
            reservedWord: tokenLabelName(type)
          });
        }
      }
      raise(toParseError, at, details = {}) {
        const loc = at instanceof Position ? at : typeof at === "number" ? this.getLoc(at) : this.optionFlags & 256 ? at.loc.start : this.getLoc(at.start);
        const pos = at instanceof Position ? loc.index : typeof at === "number" ? at : at.start;
        const error = toParseError(loc, pos, details);
        if (!(this.optionFlags & 4096)) throw error;
        if (!this.isLookahead) this.state.errors.push(error);
        return error;
      }
      raiseOverwrite(toParseError, at, details = {}) {
        const loc = at instanceof Position ? at : this.optionFlags & 256 ? at.loc.start : this.getLoc(at.start);
        const pos = at instanceof Position ? loc.index : at.start;
        const errors = this.state.errors;
        for (let i = errors.length - 1; i >= 0; i--) {
          const error = errors[i];
          if (error.pos === pos) {
            return errors[i] = toParseError(loc, pos, details);
          }
          if (error.pos < pos) break;
        }
        return this.raise(toParseError, loc, details);
      }
      updateContext(prevType) {
      }
      unexpected(loc, type) {
        throw this.raise(Errors.UnexpectedToken, loc != null ? loc : this.state.startLoc, {
          expected: type ? tokenLabelName(type) : null
        });
      }
      expectPlugin(pluginName, loc) {
        if (this.hasPlugin(pluginName)) {
          return true;
        }
        throw this.raise(Errors.MissingPlugin, loc != null ? loc : this.state.startLoc, {
          missingPlugin: [pluginName]
        });
      }
      expectOnePlugin(pluginNames) {
        if (!pluginNames.some((name) => this.hasPlugin(name))) {
          throw this.raise(Errors.MissingOneOfPlugins, this.state.startLoc, {
            missingPlugin: pluginNames
          });
        }
      }
      errorBuilder(error) {
        return (pos, lineStart2, curLine) => {
          this.raise(error, buildPosition(pos, lineStart2, curLine));
        };
      }
      errorHandlers_readInt = {
        invalidDigit: (pos, lineStart2, curLine, radix) => {
          this.raise(Errors.InvalidDigit, buildPosition(pos, lineStart2, curLine), {
            radix
          });
        },
        numericSeparatorInEscapeSequence: this.errorBuilder(Errors.NumericSeparatorInEscapeSequence),
        unexpectedNumericSeparator: this.errorBuilder(Errors.UnexpectedNumericSeparator)
      };
      errorHandlers_readCodePoint = {
        ...this.errorHandlers_readInt,
        invalidEscapeSequence: this.errorBuilder(Errors.InvalidEscapeSequence),
        invalidCodePoint: this.errorBuilder(Errors.InvalidCodePoint)
      };
      errorHandlers_readStringContents_string = {
        ...this.errorHandlers_readCodePoint,
        strictNumericEscape: (pos, lineStart2, curLine) => {
          this.recordStrictModeErrors(Errors.StrictNumericEscape, buildPosition(pos, lineStart2, curLine));
        },
        unterminated: (pos, lineStart2, curLine) => {
          throw this.raise(Errors.UnterminatedString, buildPosition(pos - 1, lineStart2, curLine));
        }
      };
      errorHandlers_readStringContents_template = {
        ...this.errorHandlers_readCodePoint,
        strictNumericEscape: this.errorBuilder(Errors.StrictNumericEscape),
        unterminated: (pos, lineStart2, curLine) => {
          throw this.raise(Errors.UnterminatedTemplate, buildPosition(pos, lineStart2, curLine));
        }
      };
    };
    ClassScope = class {
      privateNames = /* @__PURE__ */ new Set();
      loneAccessors = /* @__PURE__ */ new Map();
      undefinedPrivateNames = /* @__PURE__ */ new Map();
    };
    ClassScopeHandler = class {
      parser;
      stack = [];
      constructor(parser) {
        this.parser = parser;
      }
      current() {
        return this.stack[this.stack.length - 1];
      }
      enter() {
        this.stack.push(new ClassScope());
      }
      exit() {
        const oldClassScope = this.stack.pop();
        const current = this.current();
        for (const [name, loc] of Array.from(oldClassScope.undefinedPrivateNames)) {
          if (current) {
            if (!current.undefinedPrivateNames.has(name)) {
              current.undefinedPrivateNames.set(name, loc);
            }
          } else {
            this.parser.raise(Errors.InvalidPrivateFieldResolution, loc, {
              identifierName: name
            });
          }
        }
      }
      declarePrivateName(name, elementType, loc) {
        const {
          privateNames,
          loneAccessors,
          undefinedPrivateNames
        } = this.current();
        let redefined = privateNames.has(name);
        if (elementType & 3) {
          const accessor = redefined && loneAccessors.get(name);
          if (accessor) {
            const oldStatic = accessor & 4;
            const newStatic = elementType & 4;
            const oldKind = accessor & 3;
            const newKind = elementType & 3;
            redefined = oldKind === newKind || oldStatic !== newStatic;
            if (!redefined) loneAccessors.delete(name);
          } else if (!redefined) {
            loneAccessors.set(name, elementType);
          }
        }
        if (redefined) {
          this.parser.raise(Errors.PrivateNameRedeclaration, loc, {
            identifierName: name
          });
        }
        privateNames.add(name);
        undefinedPrivateNames.delete(name);
      }
      usePrivateName(name, loc) {
        let classScope;
        for (classScope of this.stack) {
          if (classScope.privateNames.has(name)) return;
        }
        if (classScope) {
          classScope.undefinedPrivateNames.set(name, loc);
        } else {
          this.parser.raise(Errors.InvalidPrivateFieldResolution, loc, {
            identifierName: name
          });
        }
      }
    };
    ExpressionScope = class {
      constructor(type = 0) {
        this.type = type;
      }
      canBeArrowParameterDeclaration() {
        return this.type === 2 || this.type === 1;
      }
      isCertainlyParameterDeclaration() {
        return this.type === 3;
      }
      isInitializer() {
        return this.type === 4;
      }
    };
    ArrowHeadParsingScope = class extends ExpressionScope {
      declarationErrors = /* @__PURE__ */ new Map();
      constructor(type) {
        super(type);
      }
      recordDeclarationError(ParsingErrorClass, index) {
        this.declarationErrors.set(index, ParsingErrorClass);
      }
      clearDeclarationError(index) {
        this.declarationErrors.delete(index);
      }
      iterateErrors(iterator) {
        this.declarationErrors.forEach(iterator);
      }
    };
    ExpressionScopeHandler = class {
      parser;
      stack = [new ExpressionScope()];
      constructor(parser) {
        this.parser = parser;
      }
      enter(scope) {
        this.stack.push(scope);
      }
      exit() {
        this.stack.pop();
      }
      canBeInParameters() {
        const scope = this.stack[this.stack.length - 1];
        return scope.canBeArrowParameterDeclaration() || scope.isCertainlyParameterDeclaration();
      }
      recordParameterInitializerError(toParseError, loc) {
        const {
          stack
        } = this;
        let i = stack.length - 1;
        let scope = stack[i];
        while (!scope.isCertainlyParameterDeclaration()) {
          if (scope.canBeArrowParameterDeclaration()) {
            scope.recordDeclarationError(toParseError, loc);
          } else if (!scope.isInitializer()) {
            return;
          }
          scope = stack[--i];
        }
        this.parser.raise(toParseError, loc);
      }
      recordArrowParameterBindingError(error, node) {
        const {
          stack
        } = this;
        const scope = stack[stack.length - 1];
        const origin = node.start;
        if (scope.isCertainlyParameterDeclaration()) {
          this.parser.raise(error, origin);
        } else if (scope.canBeArrowParameterDeclaration()) {
          scope.recordDeclarationError(error, origin);
        } else {
          return;
        }
      }
      recordAsyncArrowParametersError(at) {
        const {
          stack
        } = this;
        for (let i = stack.length - 1; ; i--) {
          const scope = stack[i];
          if (scope.canBeArrowParameterDeclaration()) {
            if (scope.type === 2) {
              scope.recordDeclarationError(Errors.AwaitBindingIdentifier, at);
            }
          } else if (!scope.isInitializer()) {
            return;
          }
        }
      }
      validateAsPattern() {
        const {
          stack
        } = this;
        const currentScope = stack[stack.length - 1];
        if (!currentScope.canBeArrowParameterDeclaration()) return;
        currentScope.iterateErrors((toParseError, key) => {
          this.parser.raise(toParseError, key);
          for (let i = stack.length - 2; ; i--) {
            const scope = stack[i];
            if (scope.canBeArrowParameterDeclaration()) {
              scope.clearDeclarationError(key);
            } else if (!scope.isInitializer()) {
              break;
            }
          }
        });
      }
    };
    sharedExpressionScope = new ExpressionScope();
    parameterDeclarationScope = new ExpressionScope(3);
    initializerScope = new ExpressionScope(4);
    ProductionParameterHandler = class {
      stacks = [];
      enter(flags) {
        this.stacks.push(flags);
      }
      exit() {
        this.stacks.pop();
      }
      currentFlags() {
        return this.stacks[this.stacks.length - 1];
      }
      get hasAwait() {
        return (this.currentFlags() & 2) > 0;
      }
      get allowsTopLevelAwait() {
        return (this.currentFlags() & 32) > 0;
      }
      get hasYield() {
        return (this.currentFlags() & 1) > 0;
      }
      get hasReturn() {
        return (this.currentFlags() & 4) > 0;
      }
      get hasIn() {
        return (this.currentFlags() & 8) > 0;
      }
      get inFSharpPipelineDirectBody() {
        return (this.currentFlags() & 16) === 0;
      }
    };
    UtilParser = class extends Tokenizer {
      addExtra(node, key, value, enumerable = true) {
        if (!node) return;
        let {
          extra
        } = node;
        if (extra == null) {
          extra = {};
          node.extra = extra;
        }
        if (enumerable) {
          extra[key] = value;
        } else {
          Object.defineProperty(extra, key, {
            enumerable,
            value
          });
        }
      }
      isContextual(token) {
        return this.state.type === token && !this.state.containsEsc;
      }
      isUnparsedContextual(nameStart, name) {
        if (this.input.startsWith(name, nameStart)) {
          const nextCh = this.input.charCodeAt(nameStart + name.length);
          return !(isIdentifierChar(nextCh) || nextCh === 92 || (nextCh & 64512) === 55296);
        }
        return false;
      }
      isLookaheadContextual(name) {
        const next = this.nextTokenStart();
        return this.isUnparsedContextual(next, name);
      }
      eatContextual(token) {
        if (this.isContextual(token)) {
          this.next();
          return true;
        }
        return false;
      }
      expectContextual(token, toParseError) {
        if (!this.eatContextual(token)) {
          if (toParseError != null) {
            throw this.raise(toParseError, this.state.startLoc);
          }
          this.unexpected(null, token);
        }
      }
      canInsertSemicolon() {
        return this.match(138) || this.match(4) || this.hasPrecedingLineBreak();
      }
      hasPrecedingLineBreak() {
        return hasNewLine(this.input, this.offsetToSourcePos(this.state.lastTokEndLoc.index), this.state.start);
      }
      hasFollowingLineBreak() {
        return hasNewLine(this.input, this.state.end, this.nextTokenStart());
      }
      isLineTerminator() {
        return this.eat(9) || this.canInsertSemicolon();
      }
      semicolon(allowAsi = true) {
        if (allowAsi ? this.isLineTerminator() : this.eat(9)) return;
        this.raise(Errors.MissingSemicolon, this.state.lastTokEndLoc);
      }
      expect(type, loc) {
        if (!this.eat(type)) {
          this.unexpected(loc, type);
        }
      }
      snapshotScopeStacks() {
        return {
          scopeDepth: this.scope.scopeStack.length,
          prodParamDepth: this.prodParam.stacks.length,
          classScopeDepth: this.classScope.stack.length,
          expressionScopeDepth: this.expressionScope.stack.length
        };
      }
      restoreScopeStacks(snapshot) {
        const {
          scope
        } = this;
        while (scope.scopeStack.length > snapshot.scopeDepth) scope.exit();
        this.prodParam.stacks.length = snapshot.prodParamDepth;
        this.classScope.stack.length = snapshot.classScopeDepth;
        this.expressionScope.stack.length = snapshot.expressionScopeDepth;
      }
      tryParse(fn, oldState = this.state.clone()) {
        const abortSignal = {
          node: null
        };
        const scopeStacksSnapshot = this.snapshotScopeStacks();
        try {
          const node = fn((node2 = null) => {
            abortSignal.node = node2;
            throw abortSignal;
          });
          if (this.state.errors.length > oldState.errors.length) {
            const failState = this.state;
            this.state = oldState;
            this.state.tokensLength = failState.tokensLength;
            return {
              node,
              error: failState.errors[oldState.errors.length],
              thrown: false,
              aborted: false,
              failState
            };
          }
          return {
            node,
            error: null,
            thrown: false,
            aborted: false,
            failState: null
          };
        } catch (error) {
          const failState = this.state;
          this.state = oldState;
          this.restoreScopeStacks(scopeStacksSnapshot);
          if (error instanceof SyntaxError) {
            return {
              node: null,
              error,
              thrown: true,
              aborted: false,
              failState
            };
          }
          if (error === abortSignal) {
            return {
              node: abortSignal.node,
              error: null,
              thrown: false,
              aborted: true,
              failState
            };
          }
          throw error;
        }
      }
      checkExpressionErrors(refExpressionErrors, andThrow) {
        if (!refExpressionErrors) return false;
        const {
          shorthandAssignLoc,
          doubleProtoLoc,
          privateKeyLoc,
          optionalParametersLoc,
          voidPatternLoc
        } = refExpressionErrors;
        const hasErrors = !!shorthandAssignLoc || !!doubleProtoLoc || !!optionalParametersLoc || !!privateKeyLoc || !!voidPatternLoc;
        if (!andThrow) {
          return hasErrors;
        }
        if (shorthandAssignLoc != null) {
          this.raise(Errors.InvalidCoverInitializedName, shorthandAssignLoc);
        }
        if (doubleProtoLoc != null) {
          this.raise(Errors.DuplicateProto, doubleProtoLoc);
        }
        if (privateKeyLoc != null) {
          this.raise(Errors.UnexpectedPrivateField, privateKeyLoc);
        }
        if (optionalParametersLoc != null) {
          this.unexpected(optionalParametersLoc);
        }
        if (voidPatternLoc != null) {
          this.raise(Errors.InvalidCoverDiscardElement, voidPatternLoc);
        }
      }
      isLiteralPropertyName() {
        return tokenIsLiteralPropertyName(this.state.type);
      }
      isPrivateName(node) {
        return node.type === "PrivateName";
      }
      getPrivateNameSV(node) {
        return node.id.name;
      }
      hasPropertyAsPrivateName(node) {
        return (node.type === "MemberExpression" || node.type === "OptionalMemberExpression") && this.isPrivateName(node.property);
      }
      isObjectProperty(node) {
        return node.type === "ObjectProperty";
      }
      isObjectMethod(node) {
        return node.type === "ObjectMethod";
      }
      initializeScopes(inModule = this.options.sourceType === "module") {
        const oldLabels = this.state.labels;
        this.state.labels = [];
        const oldExportedIdentifiers = this.exportedIdentifiers;
        this.exportedIdentifiers = /* @__PURE__ */ new Set();
        const oldInModule = this.inModule;
        this.inModule = inModule;
        const oldScope = this.scope;
        const ScopeHandler2 = this.getScopeHandler();
        this.scope = new ScopeHandler2(this, inModule);
        const oldProdParam = this.prodParam;
        this.prodParam = new ProductionParameterHandler();
        const oldClassScope = this.classScope;
        this.classScope = new ClassScopeHandler(this);
        const oldExpressionScope = this.expressionScope;
        this.expressionScope = new ExpressionScopeHandler(this);
        return () => {
          this.state.labels = oldLabels;
          this.exportedIdentifiers = oldExportedIdentifiers;
          this.inModule = oldInModule;
          this.scope = oldScope;
          this.prodParam = oldProdParam;
          this.classScope = oldClassScope;
          this.expressionScope = oldExpressionScope;
        };
      }
      enterInitialScopes() {
        let paramFlags = 0;
        if (this.inModule || this.optionFlags & 1) {
          paramFlags |= 2 | 32;
        }
        if (this.optionFlags & 32) {
          paramFlags |= 1;
        }
        const isCommonJS = !this.inModule && this.options.sourceType === "commonjs";
        if (isCommonJS || this.optionFlags & 2) {
          paramFlags |= 4;
        }
        this.prodParam.enter(paramFlags);
        let scopeFlags = isCommonJS ? 514 : 1;
        if (this.optionFlags & 4) {
          scopeFlags |= 512;
        }
        if (this.optionFlags & 16) {
          scopeFlags |= 16 | 32;
        }
        this.scope.enter(scopeFlags);
      }
      checkDestructuringPrivate(refExpressionErrors) {
        const {
          privateKeyLoc
        } = refExpressionErrors;
        if (privateKeyLoc !== null) {
          this.expectPlugin("destructuringPrivate", privateKeyLoc);
        }
      }
    };
    ExpressionErrors = class {
      shorthandAssignLoc = null;
      doubleProtoLoc = null;
      privateKeyLoc = null;
      optionalParametersLoc = null;
      voidPatternLoc = null;
    };
    Node = class {
      constructor(optionFlags, filename, pos, loc) {
        this.start = pos;
        this.end = 0;
        if (loc !== void 0) this.loc = new SourceLocation(loc);
        if (optionFlags & 128) this.range = [pos, 0];
        if (loc !== void 0 && filename) {
          this.loc.filename = filename;
        }
      }
      type = "";
    };
    NodePrototype = Node.prototype;
    NodeUtils = class extends UtilParser {
      createPosition(loc) {
        return loc;
      }
      startNode() {
        return this.startNodeAt(this.state.startLoc);
      }
      startNodeAt(loc) {
        this.setLoc(loc);
        const {
          optionFlags,
          filename
        } = this;
        if (!(optionFlags & 256)) {
          return new Node(optionFlags, filename, loc.index);
        }
        return new Node(optionFlags, filename, loc.index, this.createPosition(loc));
      }
      startNodeAtNode(type) {
        const {
          optionFlags,
          filename
        } = this;
        if (!(optionFlags & 256)) {
          return new Node(optionFlags, filename, type.start);
        }
        return new Node(optionFlags, filename, type.start, type.loc.start);
      }
      finishNode(node, type) {
        return this.finishNodeAt(node, type, this.state.lastTokEndLoc);
      }
      finishNodeAt(node, type, endLoc) {
        node.type = type;
        node.end = endLoc.index;
        const {
          optionFlags
        } = this;
        if (optionFlags & 256) {
          node.loc.end = this.createPosition(endLoc);
        }
        if (optionFlags & 128) node.range[1] = endLoc.index;
        if (optionFlags & 8192) this.processComment(node);
        return node;
      }
      finishNodeAtNode(node, type, endNode) {
        node.type = type;
        node.end = endNode.end;
        const {
          optionFlags
        } = this;
        if (optionFlags & 256) {
          node.loc.end = endNode.loc.end;
        }
        if (optionFlags & 128) node.range[1] = node.end;
        if (optionFlags & 8192) this.processComment(node);
        return node;
      }
      resetStartLocation(node, startLoc) {
        node.start = startLoc.index;
        const {
          optionFlags
        } = this;
        if (optionFlags & 256) {
          node.loc.start = this.createPosition(startLoc);
        }
        if (optionFlags & 128) node.range[0] = startLoc.index;
      }
      resetEndLocation(node, endLoc = this.state.lastTokEndLoc) {
        node.end = endLoc.index;
        const {
          optionFlags
        } = this;
        if (optionFlags & 256) {
          node.loc.end = this.createPosition(endLoc);
        }
        if (optionFlags & 128) node.range[1] = endLoc.index;
      }
      resetStartLocationFromNode(node, locationNode) {
        node.start = locationNode.start;
        const {
          optionFlags
        } = this;
        if (optionFlags & 256) {
          node.loc.start = locationNode.loc.start;
        }
        if (optionFlags & 128) node.range[0] = locationNode.start;
      }
      resetEndLocationFromNode(node, locationNode) {
        node.end = locationNode.end;
        const {
          optionFlags
        } = this;
        if (optionFlags & 256) {
          node.loc.end = locationNode.loc.end;
        }
        if (optionFlags & 128) node.range[1] = locationNode.end;
      }
      castNodeTo(node, type) {
        node.type = type;
        return node;
      }
      cloneIdentifier(node) {
        const {
          type,
          start,
          end,
          loc,
          range,
          name
        } = node;
        const cloned = Object.create(NodePrototype);
        cloned.type = type;
        cloned.start = start;
        cloned.end = end;
        cloned.loc = loc;
        cloned.range = range;
        cloned.name = name;
        if (node.extra) cloned.extra = node.extra;
        return cloned;
      }
      cloneStringLiteral(node) {
        const {
          type,
          start,
          end,
          loc,
          range,
          extra
        } = node;
        const cloned = Object.create(NodePrototype);
        cloned.type = type;
        cloned.start = start;
        cloned.end = end;
        cloned.loc = loc;
        cloned.range = range;
        cloned.extra = extra;
        cloned.value = node.value;
        return cloned;
      }
    };
    unwrapParenthesizedExpression = (node) => {
      return node.type === "ParenthesizedExpression" ? unwrapParenthesizedExpression(node.expression) : node;
    };
    LValParser = class extends NodeUtils {
      raiseOnce(toParseError, node) {
        const {
          errors
        } = this.state;
        const length = errors.length;
        const error = this.raise(toParseError, node);
        if (errors.length === length) return;
        for (let i = length - 1; i >= 0; i--) {
          if (errors[i].pos === error.pos && errors[i].reasonCode === error.reasonCode) {
            errors.pop();
            return;
          }
        }
      }
      toAssignable(node, isLHS = false) {
        let parenthesized = void 0;
        if (node.type === "ParenthesizedExpression" || node.extra?.parenthesized) {
          parenthesized = unwrapParenthesizedExpression(node);
          if (isLHS) {
            if (parenthesized.type === "Identifier") {
              this.expressionScope.recordArrowParameterBindingError(Errors.InvalidParenthesizedAssignment, node);
            } else if (parenthesized.type !== "CallExpression" && parenthesized.type !== "MemberExpression" && !this.isOptionalMemberExpression(parenthesized)) {
              this.raiseOnce(Errors.InvalidParenthesizedAssignment, node);
            }
          } else {
            this.raiseOnce(Errors.InvalidParenthesizedAssignment, node);
          }
        }
        switch (node.type) {
          case "Identifier":
          case "ObjectPattern":
          case "ArrayPattern":
          case "AssignmentPattern":
          case "RestElement":
          case "VoidPattern":
            break;
          case "ObjectExpression":
            this.castNodeTo(node, "ObjectPattern");
            for (let i = 0, length = node.properties.length, last = length - 1; i < length; i++) {
              const prop = node.properties[i];
              const isLast = i === last;
              this.toAssignableObjectExpressionProp(prop, isLast, isLHS);
              if (isLast && prop.type === "RestElement" && node.extra?.trailingCommaLoc) {
                this.raise(Errors.RestTrailingComma, node.extra.trailingCommaLoc);
              }
            }
            break;
          case "ObjectProperty": {
            const {
              key,
              value
            } = node;
            if (this.isPrivateName(key)) {
              this.classScope.usePrivateName(this.getPrivateNameSV(key), key.start);
            }
            this.toAssignable(value, isLHS);
            break;
          }
          case "SpreadElement": {
            throw new Error("Internal @babel/parser error (this is a bug, please report it). SpreadElement should be converted by .toAssignable's caller.");
          }
          case "ArrayExpression":
            this.castNodeTo(node, "ArrayPattern");
            this.toAssignableList(node.elements, node.extra?.trailingCommaLoc, isLHS);
            break;
          case "AssignmentExpression":
            if (node.operator !== "=") {
              this.raise(Errors.MissingEqInAssignment, this.optionFlags & 256 ? node.left.loc.end : node.left);
            }
            this.castNodeTo(node, "AssignmentPattern");
            delete node.operator;
            if (node.left.type === "VoidPattern") {
              this.raise(Errors.VoidPatternInitializer, node.left);
            }
            this.toAssignable(node.left, isLHS);
            break;
          case "ParenthesizedExpression":
            this.toAssignable(parenthesized, isLHS);
            break;
        }
      }
      toAssignableObjectExpressionProp(prop, isLast, isLHS) {
        if (prop.type === "ObjectMethod") {
          this.raise(prop.kind === "get" || prop.kind === "set" ? Errors.PatternHasAccessor : Errors.PatternHasMethod, prop.key);
        } else if (prop.type === "SpreadElement") {
          this.castNodeTo(prop, "RestElement");
          const arg = prop.argument;
          this.checkToRestConversion(arg, false);
          this.toAssignable(arg, isLHS);
          if (!isLast) {
            this.raise(Errors.RestTrailingComma, prop);
          }
        } else {
          this.toAssignable(prop, isLHS);
        }
      }
      toAssignableList(exprList, trailingCommaLoc, isLHS) {
        const end = exprList.length - 1;
        for (let i = 0; i <= end; i++) {
          const elt = exprList[i];
          if (!elt) continue;
          this.toAssignableListItem(exprList, i, isLHS);
          if (elt.type === "RestElement") {
            if (i < end) {
              this.raise(Errors.RestTrailingComma, elt);
            } else if (trailingCommaLoc) {
              this.raise(Errors.RestTrailingComma, trailingCommaLoc);
            }
          }
        }
      }
      toAssignableListItem(exprList, index, isLHS) {
        const node = exprList[index];
        if (node.type === "SpreadElement") {
          this.castNodeTo(node, "RestElement");
          const arg = node.argument;
          this.checkToRestConversion(arg, true);
          this.toAssignable(arg, isLHS);
        } else {
          this.toAssignable(node, isLHS);
        }
      }
      isAssignable(node, isBinding) {
        switch (node.type) {
          case "Identifier":
          case "ObjectPattern":
          case "ArrayPattern":
          case "AssignmentPattern":
          case "RestElement":
          case "VoidPattern":
            return true;
          case "ObjectExpression": {
            const last = node.properties.length - 1;
            return node.properties.every((prop, i) => {
              return prop.type !== "ObjectMethod" && (i === last || prop.type !== "SpreadElement") && this.isAssignable(prop);
            });
          }
          case "ObjectProperty":
            return this.isAssignable(node.value);
          case "SpreadElement":
            return this.isAssignable(node.argument);
          case "ArrayExpression":
            return node.elements.every((element) => element === null || this.isAssignable(element));
          case "AssignmentExpression":
            return node.operator === "=";
          case "ParenthesizedExpression":
            return this.isAssignable(node.expression);
          case "MemberExpression":
          case "OptionalMemberExpression":
            return !isBinding;
          default:
            return false;
        }
      }
      toReferencedList(exprList, isParenthesizedExpr) {
        return exprList;
      }
      parseSpread(refExpressionErrors) {
        const node = this.startNode();
        this.next();
        node.argument = this.parseMaybeAssignAllowIn(refExpressionErrors);
        return this.finishNode(node, "SpreadElement");
      }
      parseRestBinding() {
        const node = this.startNode();
        this.next();
        const argument = this.parseBindingAtom();
        if (argument.type === "VoidPattern") {
          this.raise(Errors.UnexpectedVoidPattern, argument);
        }
        node.argument = argument;
        return this.finishNode(node, "RestElement");
      }
      parseBindingAtom() {
        switch (this.state.type) {
          case 0: {
            const node = this.startNode();
            this.next();
            node.elements = this.parseBindingList(1, 93, 1);
            return this.finishNode(node, "ArrayPattern");
          }
          case 2:
            return this.parseObjectLike(4, true);
          case 84:
            return this.parseVoidPattern(null);
        }
        return this.parseIdentifier();
      }
      parseBindingList(close, closeCharCode, flags) {
        const allowEmpty = flags & 1;
        const elts = [];
        let first = true;
        while (!this.eat(close)) {
          if (first) {
            first = false;
          } else {
            this.expect(8);
          }
          if (allowEmpty && this.match(8)) {
            elts.push(null);
          } else if (this.eat(close)) {
            break;
          } else if (this.match(17)) {
            let rest = this.parseRestBinding();
            if (flags & 2) {
              rest = this.parseFunctionParamType(rest);
            }
            elts.push(rest);
            if (!this.checkCommaAfterRest(closeCharCode)) {
              this.expect(close);
              break;
            }
          } else {
            const decorators = [];
            if (flags & 2) {
              if (this.match(22) && this.hasPlugin("decorators")) {
                this.raise(Errors.UnsupportedParameterDecorator, this.state.startLoc);
              }
              while (this.match(22)) {
                decorators.push(this.parseDecorator());
              }
            }
            elts.push(this.parseBindingElement(flags, decorators));
          }
        }
        return elts;
      }
      parseBindingRestProperty(prop) {
        this.next();
        if (this.hasPlugin("discardBinding") && this.match(84)) {
          prop.argument = this.parseVoidPattern(null);
          this.raise(Errors.UnexpectedVoidPattern, prop.argument);
        } else {
          prop.argument = this.parseIdentifier();
        }
        this.checkCommaAfterRest(125);
        return this.finishNode(prop, "RestElement");
      }
      parseBindingProperty() {
        const {
          type,
          startLoc
        } = this.state;
        if (type === 17) {
          return this.parseBindingRestProperty(this.startNode());
        }
        const prop = this.startNode();
        if (type === 137) {
          this.expectPlugin("destructuringPrivate", startLoc);
          this.classScope.usePrivateName(this.state.value, startLoc);
          prop.key = this.parsePrivateName();
        } else {
          this.parsePropertyName(prop);
        }
        prop.method = false;
        return this.parseObjPropValue(prop, startLoc, false, false, true, false);
      }
      parseBindingElement(flags, decorators) {
        const {
          startLoc
        } = this.state;
        const left = this.parseMaybeDefault();
        if (flags & 2) {
          this.parseFunctionParamType(left);
        }
        if (decorators.length) {
          left.decorators = decorators;
          this.resetStartLocationFromNode(left, decorators[0]);
        }
        const elt = this.parseMaybeDefault(startLoc, left);
        return elt;
      }
      parseFunctionParamType(param) {
        return param;
      }
      parseMaybeDefault(startLoc, left) {
        startLoc ??= this.state.startLoc;
        left = left ?? this.parseBindingAtom();
        if (!this.eat(25)) return left;
        const node = this.startNodeAt(startLoc);
        if (left.type === "VoidPattern") {
          this.raise(Errors.VoidPatternInitializer, left);
        }
        node.left = left;
        node.right = this.parseMaybeAssignAllowIn();
        return this.finishNode(node, "AssignmentPattern");
      }
      isValidLVal(type, disallowCallExpression, isUnparenthesizedInAssign, binding) {
        switch (type) {
          case "AssignmentPattern":
            return "left";
          case "RestElement":
            return "argument";
          case "ObjectProperty":
            return "value";
          case "ParenthesizedExpression":
            return "expression";
          case "ArrayPattern":
            return "elements";
          case "ObjectPattern":
            return "properties";
          case "VoidPattern":
            return true;
          case "CallExpression":
            if (!disallowCallExpression && !this.state.strict && this.optionFlags & 16384) {
              return true;
            }
        }
        return false;
      }
      isOptionalMemberExpression(expression) {
        return expression.type === "OptionalMemberExpression";
      }
      checkLVal(expression, ancestor, binding = 64, checkClashes = false, strictModeChanged = false, hasParenthesizedAncestor = false, disallowCallExpression = false) {
        const type = expression.type;
        if (this.isObjectMethod(expression)) return;
        const isOptionalMemberExpression = this.isOptionalMemberExpression(expression);
        if (isOptionalMemberExpression || type === "MemberExpression") {
          if (isOptionalMemberExpression) {
            this.expectPlugin("optionalChainingAssign", expression.start);
            if (ancestor.type !== "AssignmentExpression") {
              this.raise(Errors.InvalidLhsOptionalChaining, expression, {
                ancestor
              });
            }
          }
          if (binding !== 64) {
            this.raise(Errors.InvalidPropertyBindingPattern, expression);
          }
          return;
        }
        if (type === "Identifier") {
          this.checkIdentifier(expression, binding, strictModeChanged);
          const {
            name
          } = expression;
          if (checkClashes) {
            if (checkClashes.has(name)) {
              this.raise(Errors.ParamDupe, expression);
            } else {
              checkClashes.add(name);
            }
          }
          return;
        } else if (type === "VoidPattern" && ancestor.type === "CatchClause") {
          this.raise(Errors.VoidPatternCatchClauseParam, expression);
        }
        const unwrappedExpression = unwrapParenthesizedExpression(expression);
        disallowCallExpression ||= binding !== 64 || unwrappedExpression.type === "CallExpression" && (unwrappedExpression.callee.type === "Import" || unwrappedExpression.callee.type === "Super");
        const validity = this.isValidLVal(type, disallowCallExpression, !(hasParenthesizedAncestor || expression.extra?.parenthesized) && ancestor.type === "AssignmentExpression", binding);
        if (validity === true) return;
        if (validity === false) {
          const ParseErrorClass = binding === 64 ? Errors.InvalidLhs : Errors.InvalidLhsBinding;
          this.raise(ParseErrorClass, expression, {
            ancestor
          });
          return;
        }
        let key, isParenthesizedExpression;
        if (typeof validity === "string") {
          key = validity;
          isParenthesizedExpression = type === "ParenthesizedExpression";
        } else {
          [key, isParenthesizedExpression] = validity;
        }
        const nextAncestor = type === "ArrayPattern" || type === "ObjectPattern" ? {
          type
        } : ancestor;
        const val = expression[key];
        if (Array.isArray(val)) {
          for (const child of val) {
            if (child) {
              this.checkLVal(child, nextAncestor, binding, checkClashes, strictModeChanged, isParenthesizedExpression, true);
            }
          }
        } else if (val) {
          this.checkLVal(val, nextAncestor, binding, checkClashes, strictModeChanged, isParenthesizedExpression, disallowCallExpression);
        }
      }
      checkIdentifier(at, bindingType, strictModeChanged = false) {
        this.checkStrictBindReservedWord(at, bindingType, strictModeChanged);
        if (bindingType & 8192 && at.name === "let") {
          this.raise(Errors.LetInLexicalBinding, at);
        }
        if (!(bindingType & 64)) {
          this.declareNameFromIdentifier(at, bindingType);
        }
      }
      checkStrictBindReservedWord(at, bindingType, strictModeChanged = false) {
        if (this.state.strict && (strictModeChanged ? isStrictBindReservedWord(at.name, this.inModule) : isStrictBindOnlyReservedWord(at.name))) {
          if (bindingType === 64) {
            this.raise(Errors.StrictEvalArguments, at, {
              referenceName: at.name
            });
          } else {
            this.raise(Errors.StrictEvalArgumentsBinding, at, {
              bindingName: at.name
            });
          }
        }
      }
      declareNameFromIdentifier(identifier, binding) {
        this.scope.declareName(identifier.name, binding, identifier.start);
      }
      checkToRestConversion(node, allowPattern) {
        switch (node.type) {
          case "ParenthesizedExpression":
            this.checkToRestConversion(node.expression, allowPattern);
            break;
          case "Identifier":
          case "MemberExpression":
            break;
          case "ArrayExpression":
          case "ObjectExpression":
            if (allowPattern) break;
          default:
            this.raise(Errors.InvalidRestAssignmentPattern, node);
        }
      }
      checkCommaAfterRest(close) {
        if (!this.match(8)) {
          return false;
        }
        this.raise(this.lookaheadCharCode() === close ? Errors.RestTrailingComma : Errors.ElementAfterRest, this.state.startLoc);
        return true;
      }
    };
    ExpressionParser = class extends LValParser {
      checkProto(prop, sawProto, refExpressionErrors) {
        if (prop.type === "SpreadElement" || this.isObjectMethod(prop) || prop.computed || prop.shorthand) {
          return sawProto;
        }
        const key = prop.key;
        const name = key.type === "Identifier" ? key.name : key.value;
        if (name === "__proto__") {
          if (sawProto) {
            if (refExpressionErrors) {
              if (refExpressionErrors.doubleProtoLoc === null) {
                refExpressionErrors.doubleProtoLoc = this.getLoc(key.start);
              }
            } else {
              this.raise(Errors.DuplicateProto, key);
            }
          }
          return true;
        }
        return sawProto;
      }
      shouldExitDescending(expr) {
        return expr.type === "ArrowFunctionExpression" && !expr.extra?.parenthesized;
      }
      getExpression() {
        this.enterInitialScopes();
        this.nextToken();
        if (this.match(138)) {
          throw this.raise(Errors.ParseExpressionEmptyInput, this.state.startLoc);
        }
        const expr = this.parseExpression();
        if (!this.match(138)) {
          throw this.raise(Errors.ParseExpressionExpectsEOF, this.state.startLoc, {
            unexpected: this.input.codePointAt(this.state.start)
          });
        }
        this.finalizeRemainingComments();
        expr.comments = this.comments;
        expr.errors = this.state.errors;
        if (this.optionFlags & 512) {
          expr.tokens = createExportedTokens(this.tokens);
        }
        return expr;
      }
      parseExpression(disallowIn, refExpressionErrors) {
        if (disallowIn ? this.enterDisallowIn() : this.enterAllowIn()) {
          try {
            return this.parseExpressionBase(refExpressionErrors);
          } finally {
            this.prodParam.exit();
          }
        }
        return this.parseExpressionBase(refExpressionErrors);
      }
      parseExpressionBase(refExpressionErrors) {
        const startLoc = this.state.startLoc;
        const expr = this.parseMaybeAssign(refExpressionErrors);
        if (this.match(8)) {
          const node = this.startNodeAt(startLoc);
          node.expressions = [expr];
          while (this.eat(8)) {
            node.expressions.push(this.parseMaybeAssign(refExpressionErrors));
          }
          this.toReferencedList(node.expressions);
          return this.finishNode(node, "SequenceExpression");
        }
        return expr;
      }
      parseMaybeAssignDisallowIn(refExpressionErrors) {
        if (this.enterDisallowIn()) {
          try {
            return this.parseMaybeAssign(refExpressionErrors);
          } finally {
            this.prodParam.exit();
          }
        }
        return this.parseMaybeAssign(refExpressionErrors);
      }
      parseMaybeAssignAllowIn(refExpressionErrors, isParenItem) {
        if (this.enterAllowIn()) {
          try {
            return this.parseMaybeAssign(refExpressionErrors, isParenItem);
          } finally {
            this.prodParam.exit();
          }
        }
        return this.parseMaybeAssign(refExpressionErrors, isParenItem);
      }
      setOptionalParametersError(refExpressionErrors) {
        refExpressionErrors.optionalParametersLoc = this.state.startLoc;
      }
      parseMaybeAssign(refExpressionErrors, isParenItem) {
        const startLoc = this.state.startLoc;
        const isYield = this.isContextual(107);
        if (isYield) {
          if (this.prodParam.hasYield) {
            this.next();
            let left2 = this.parseYield(startLoc);
            if (isParenItem) {
              left2 = this.parseParenItem(left2, startLoc);
            }
            return left2;
          }
        }
        let ownExpressionErrors;
        let inInitializerScope = false;
        if (refExpressionErrors) {
          ownExpressionErrors = false;
        } else {
          refExpressionErrors = new ExpressionErrors();
          ownExpressionErrors = true;
          if (this.expressionScope.canBeInParameters()) {
            this.expressionScope.enter(initializerScope);
            inInitializerScope = true;
          }
        }
        this.state.canStartArrow = true;
        let left = this.parseMaybeConditional(refExpressionErrors);
        if (isParenItem) {
          left = this.parseParenItem(left, startLoc);
        }
        if (tokenIsAssignment(this.state.type) && !(this.match(27) && this.state.lastTokEndLoc.index === this.state.regExpAllowedAt)) {
          const node = this.startNodeAt(startLoc);
          const operator = this.state.value;
          node.operator = operator;
          if (this.match(25)) {
            this.toAssignable(left, true);
            node.left = left;
            const startIndex = startLoc.index;
            if (refExpressionErrors.doubleProtoLoc != null && refExpressionErrors.doubleProtoLoc.index >= startIndex) {
              refExpressionErrors.doubleProtoLoc = null;
            }
            if (refExpressionErrors.shorthandAssignLoc != null && refExpressionErrors.shorthandAssignLoc.index >= startIndex) {
              refExpressionErrors.shorthandAssignLoc = null;
            }
            if (refExpressionErrors.privateKeyLoc != null && refExpressionErrors.privateKeyLoc.index >= startIndex) {
              this.checkDestructuringPrivate(refExpressionErrors);
              refExpressionErrors.privateKeyLoc = null;
            }
            if (refExpressionErrors.voidPatternLoc != null && refExpressionErrors.voidPatternLoc.index >= startIndex) {
              refExpressionErrors.voidPatternLoc = null;
            }
          } else {
            node.left = left;
          }
          this.next();
          node.right = this.parseMaybeAssign();
          if (inInitializerScope) this.expressionScope.exit();
          this.checkLVal(left, this.finishNode(node, "AssignmentExpression"), void 0, void 0, void 0, void 0, operator === "||=" || operator === "&&=" || operator === "??=");
          return node;
        } else if (ownExpressionErrors) {
          this.checkExpressionErrors(refExpressionErrors, true);
          if (inInitializerScope) this.expressionScope.exit();
        }
        if (isYield) {
          const {
            type
          } = this.state;
          const startsExpr2 = this.hasPlugin("v8intrinsic") ? tokenCanStartExpression(type) : tokenCanStartExpression(type) && !this.match(50);
          if (startsExpr2 && !this.isAmbiguousPrefixOrIdentifier()) {
            this.raiseOverwrite(Errors.YieldNotInGeneratorFunction, startLoc);
            return this.parseYield(startLoc);
          }
        }
        return left;
      }
      parseMaybeConditional(refExpressionErrors) {
        const startLoc = this.state.startLoc;
        const expr = this.parseExprOps(refExpressionErrors);
        if (this.shouldExitDescending(expr)) {
          return expr;
        }
        return this.parseConditional(expr, startLoc, refExpressionErrors);
      }
      parseConditional(expr, startLoc, refExpressionErrors) {
        if (this.eat(13)) {
          const node = this.startNodeAt(startLoc);
          node.test = expr;
          node.consequent = this.parseMaybeAssignAllowIn();
          this.expect(10);
          node.alternate = this.parseMaybeAssign();
          return this.finishNode(node, "ConditionalExpression");
        }
        return expr;
      }
      parseMaybeUnaryOrPrivate(refExpressionErrors) {
        return this.match(137) ? this.parsePrivateName() : this.parseMaybeUnary(refExpressionErrors);
      }
      parseExprOps(refExpressionErrors) {
        const startLoc = this.state.startLoc;
        const expr = this.parseMaybeUnaryOrPrivate(refExpressionErrors);
        if (this.shouldExitDescending(expr)) {
          return expr;
        }
        return this.parseExprOp(expr, startLoc, -1);
      }
      isEscapedKeywordOperatorAfterLineBreak() {
        return tokenIsKeyword(this.state.type) && this.state.containsEsc && this.hasPrecedingLineBreak();
      }
      isBinaryOperator(op) {
        return tokenIsOperator(op) && (this.prodParam.hasIn || op !== 54) && !this.isEscapedKeywordOperatorAfterLineBreak();
      }
      parseExprOp(left, leftStartLoc, minPrec) {
        const op = this.state.type;
        const isOperator = this.isBinaryOperator(op);
        if (this.isPrivateName(left)) {
          const value = this.getPrivateNameSV(left);
          if (minPrec >= tokenOperatorPrecedence(54) || op !== 54 || !isOperator) {
            this.raise(Errors.PrivateInExpectedIn, leftStartLoc, {
              identifierName: value
            });
          }
          this.classScope.usePrivateName(value, leftStartLoc);
        }
        if (isOperator) {
          let prec = tokenOperatorPrecedence(op);
          if (prec > minPrec) {
            if (op === 35) {
              this.expectPlugin("pipelineOperator");
              if (this.prodParam.inFSharpPipelineDirectBody) {
                return left;
              }
            }
            const node = this.startNodeAt(leftStartLoc);
            node.left = left;
            node.operator = this.state.value;
            const logical = op === 37 || op === 38;
            const coalesce = op === 36;
            if (coalesce) {
              prec = tokenOperatorPrecedence(38);
            }
            this.next();
            node.right = this.parseExprOpRightExpr(op, prec);
            const finishedNode = this.finishNode(node, logical || coalesce ? "LogicalExpression" : "BinaryExpression");
            const nextOp = this.state.type;
            if (coalesce && (nextOp === 37 || nextOp === 38) || logical && nextOp === 36) {
              throw this.raise(Errors.MixingCoalesceWithLogical, this.state.startLoc);
            }
            return this.parseExprOp(finishedNode, leftStartLoc, minPrec);
          }
        }
        return left;
      }
      parseExprOpRightExpr(op, prec) {
        switch (op) {
          case 35:
            switch (this.getPluginOption("pipelineOperator", "proposal")) {
              case "hack":
                return this.withTopicBindingContext(() => {
                  return this.parseHackPipeBody();
                });
              case "fsharp":
                return this.parseFSharpPipelineBody(prec);
            }
          default:
            return this.parseExprOpBaseRightExpr(op, prec);
        }
      }
      parseExprOpBaseRightExpr(op, prec) {
        const startLoc = this.state.startLoc;
        this.state.canStartArrow = false;
        return this.parseExprOp(this.parseMaybeUnaryOrPrivate(), startLoc, tokenIsRightAssociative(op) ? prec - 1 : prec);
      }
      parseHackPipeBody() {
        const {
          startLoc
        } = this.state;
        const body = this.parseMaybeAssign();
        const requiredParentheses = UnparenthesizedPipeBodyDescriptions.has(body.type);
        if (requiredParentheses && !body.extra?.parenthesized) {
          this.raise(Errors.PipeUnparenthesizedBody, startLoc, {
            type: body.type
          });
        }
        if (!this.topicReferenceWasUsedInCurrentContext()) {
          this.raise(Errors.PipeTopicUnused, startLoc);
        }
        return body;
      }
      checkExponentialAfterUnary(node) {
        if (this.match(53)) {
          this.raise(Errors.UnexpectedTokenUnaryExponentiation, node.argument);
        }
      }
      parseMaybeUnary(refExpressionErrors, sawUnary) {
        const startLoc = this.state.startLoc;
        const isAwait = this.isContextual(93);
        if (isAwait && this.recordAwaitIfAllowed()) {
          this.next();
          const expr2 = this.parseAwait(startLoc);
          if (!sawUnary) this.checkExponentialAfterUnary(expr2);
          return expr2;
        }
        if (tokenIsPrefix(this.state.type)) {
          const update = this.match(30);
          const node = this.startNode();
          node.operator = this.state.value;
          node.prefix = true;
          this.state.canStartArrow = false;
          if (this.match(68)) {
            this.expectPlugin("throwExpressions");
          }
          const isDelete = this.match(85);
          this.next();
          node.argument = this.parseMaybeUnary(null, true);
          this.checkExpressionErrors(refExpressionErrors, true);
          if (this.state.strict && isDelete) {
            const arg = unwrapParenthesizedExpression(node.argument);
            if (arg.type === "Identifier") {
              this.raise(Errors.StrictDelete, node);
            } else if (this.hasPropertyAsPrivateName(arg)) {
              this.raise(Errors.DeletePrivateField, node);
            }
          }
          if (!update) {
            if (!sawUnary) {
              this.checkExponentialAfterUnary(node);
            }
            return this.finishNode(node, "UnaryExpression");
          }
          const result = this.finishNode(node, "UpdateExpression");
          this.checkLVal(result.argument, result);
          return result;
        }
        const expr = this.parseUpdate(refExpressionErrors);
        if (isAwait) {
          const {
            type
          } = this.state;
          const startsExpr2 = this.hasPlugin("v8intrinsic") ? tokenCanStartExpression(type) : tokenCanStartExpression(type) && !this.match(50);
          if (startsExpr2 && !this.isAmbiguousPrefixOrIdentifier()) {
            this.raiseOverwrite(Errors.AwaitNotInAsyncContext, startLoc);
            return this.parseAwait(startLoc);
          }
        }
        return expr;
      }
      parseUpdate(refExpressionErrors) {
        const startLoc = this.state.startLoc;
        let expr = this.parseExprSubscripts(refExpressionErrors);
        if (this.checkExpressionErrors(refExpressionErrors, false)) return expr;
        while (tokenIsPostfix(this.state.type) && !this.canInsertSemicolon()) {
          const node = this.startNodeAt(startLoc);
          node.operator = this.state.value;
          node.prefix = false;
          node.argument = expr;
          this.next();
          this.checkLVal(expr, expr = this.finishNode(node, "UpdateExpression"));
        }
        return expr;
      }
      parseExprSubscripts(refExpressionErrors) {
        const startLoc = this.state.startLoc;
        if (refExpressionErrors != null && (this.match(2) || this.match(0))) {
          const atomExpressionErrors = new ExpressionErrors();
          const expr2 = this.parseExprAtom(atomExpressionErrors);
          const result = this.parseSubscripts(expr2, startLoc);
          if (result !== expr2) {
            this.checkExpressionErrors(atomExpressionErrors, true);
          } else {
            refExpressionErrors.shorthandAssignLoc ??= atomExpressionErrors.shorthandAssignLoc;
            refExpressionErrors.doubleProtoLoc ??= atomExpressionErrors.doubleProtoLoc;
            refExpressionErrors.privateKeyLoc ??= atomExpressionErrors.privateKeyLoc;
            refExpressionErrors.optionalParametersLoc ??= atomExpressionErrors.optionalParametersLoc;
            refExpressionErrors.voidPatternLoc ??= atomExpressionErrors.voidPatternLoc;
          }
          return result;
        }
        const expr = this.parseExprAtom(refExpressionErrors);
        if (this.shouldExitDescending(expr)) {
          return expr;
        }
        return this.parseSubscripts(expr, startLoc);
      }
      parseSubscripts(base, startLoc, noCalls) {
        const state = {
          optionalChainMember: false,
          maybeAsyncArrow: this.atPossibleAsyncArrow(base),
          stop: false
        };
        do {
          base = this.parseSubscript(base, startLoc, noCalls, state);
          state.maybeAsyncArrow = false;
        } while (!state.stop);
        return base;
      }
      parseSubscript(base, startLoc, noCalls, state) {
        const {
          type
        } = this.state;
        if (!noCalls && type === 11) {
          return this.parseBind(base, startLoc, state);
        } else if (tokenIsTemplate(type)) {
          return this.parseTaggedTemplateExpression(base, startLoc, state);
        }
        let optional = false;
        if (type === 14) {
          if (noCalls) {
            this.raise(Errors.OptionalChainingNoNew, this.state.startLoc);
            if (this.lookaheadCharCode() === 40) {
              return this.stopParseSubscript(base, state);
            }
          }
          state.optionalChainMember = optional = true;
          this.next();
        }
        if (!noCalls && this.match(6)) {
          return this.parseCoverCallAndAsyncArrowHead(base, startLoc, state, optional);
        } else {
          const computed = this.eat(0);
          if (computed || optional || this.eat(12)) {
            return this.parseMember(base, startLoc, state, computed, optional);
          } else {
            return this.stopParseSubscript(base, state);
          }
        }
      }
      stopParseSubscript(base, state) {
        state.stop = true;
        return base;
      }
      parseMember(base, startLoc, state, computed, optional) {
        const node = this.startNodeAt(startLoc);
        node.object = base;
        node.computed = computed;
        if (computed) {
          node.property = this.parseExpression();
          this.expect(1);
        } else if (this.match(137)) {
          if (base.type === "Super") {
            this.raise(Errors.SuperPrivateField, startLoc);
          }
          this.classScope.usePrivateName(this.state.value, this.state.startLoc);
          node.property = this.parsePrivateName();
        } else {
          node.property = this.parseIdentifier(true);
        }
        if (state.optionalChainMember) {
          node.optional = optional;
          return this.finishNode(node, "OptionalMemberExpression");
        } else {
          return this.finishNode(node, "MemberExpression");
        }
      }
      parseBind(base, startLoc, state) {
        const node = this.startNodeAt(startLoc);
        node.object = base;
        this.next();
        const callee = this.parseNoCallExpr((base2) => {
          throw this.raise(Errors.UnsupportedBindRHS, base2);
        });
        if (callee.type === "Super" || callee.type === "Import") {
          throw this.raise(Errors.UnsupportedBindRHS, callee);
        }
        node.callee = callee;
        state.stop = true;
        return this.parseSubscripts(this.finishNode(node, "BindExpression"), startLoc, false);
      }
      parseCoverCallAndAsyncArrowHead(base, startLoc, state, optional) {
        let refExpressionErrors = null;
        this.next();
        const node = this.startNodeAt(startLoc);
        node.callee = base;
        const {
          maybeAsyncArrow,
          optionalChainMember
        } = state;
        if (maybeAsyncArrow) {
          this.expressionScope.enter(newAsyncArrowScope());
          refExpressionErrors = new ExpressionErrors();
        }
        if (optionalChainMember) {
          node.optional = optional;
        }
        if (optional) {
          node.arguments = this.parseCallExpressionArguments();
        } else {
          node.arguments = this.parseCallExpressionArguments(base.type !== "Super", node, refExpressionErrors);
        }
        const finishedNode = this.finishCallExpression(node, optionalChainMember);
        if (maybeAsyncArrow && !optional) {
          const errorsLength = this.state.errors.length;
          const asyncArrowHead = this.parseAsyncArrowHead(startLoc);
          if (asyncArrowHead) {
            const returnTypeErrors = this.state.errors.length > errorsLength ? this.state.errors.splice(errorsLength) : void 0;
            state.stop = true;
            this.checkDestructuringPrivate(refExpressionErrors);
            this.expressionScope.validateAsPattern();
            this.expressionScope.exit();
            if (returnTypeErrors) this.state.errors.push(...returnTypeErrors);
            return this.parseAsyncArrowFromCallExpression(asyncArrowHead, finishedNode);
          }
        }
        if (maybeAsyncArrow) {
          this.checkExpressionErrors(refExpressionErrors, true);
          this.expressionScope.exit();
        }
        this.toReferencedList(node.arguments);
        return finishedNode;
      }
      parseTaggedTemplateExpression(base, startLoc, state) {
        const node = this.startNodeAt(startLoc);
        node.tag = base;
        node.quasi = this.parseTemplate(true);
        if (state.optionalChainMember) {
          this.raise(Errors.OptionalChainingNoTemplate, startLoc);
        }
        return this.finishNode(node, "TaggedTemplateExpression");
      }
      atPossibleAsyncArrow(base) {
        return base.type === "Identifier" && base.name === "async" && this.state.lastTokEndLoc.index === base.end && !this.canInsertSemicolon() && base.end - base.start === 5 && this.state.canStartArrow;
      }
      finishCallExpression(node, optional) {
        if (node.callee.type === "Import") {
          if (node.arguments.length === 0 || node.arguments.length > 2) {
            this.raise(Errors.ImportCallArity, node);
          } else {
            for (const arg of node.arguments) {
              if (arg.type === "SpreadElement") {
                this.raise(Errors.ImportCallSpreadArgument, arg);
              }
            }
          }
        }
        return this.finishNode(node, optional ? "OptionalCallExpression" : "CallExpression");
      }
      parseCallExpressionArguments(allowPlaceholder, nodeForExtra, refExpressionErrors) {
        const elts = [];
        let first = true;
        while (!this.eat(7)) {
          if (first) {
            first = false;
          } else {
            this.expect(8);
            if (this.match(7)) {
              if (nodeForExtra) {
                this.addTrailingCommaExtraToNode(nodeForExtra);
              }
              this.next();
              break;
            }
          }
          const elt = this.parseExprListItem(7, false, refExpressionErrors, allowPlaceholder);
          if (elt !== null) elts.push(elt);
        }
        return elts;
      }
      parseAsyncArrowHead(startLoc) {
        return this.match(15) && !this.canInsertSemicolon() ? this.startNodeAt(startLoc) : void 0;
      }
      parseAsyncArrowFromCallExpression(node, call) {
        this.resetPreviousNodeTrailingComments(call);
        this.expect(15);
        this.parseArrowExpression(node, call.arguments, true, call.extra?.trailingCommaLoc);
        if (call.innerComments) {
          setInnerComments(node, call.innerComments);
        }
        if (call.callee.trailingComments) {
          setInnerComments(node, call.callee.trailingComments);
        }
        return node;
      }
      parseNoCallExpr(onUnparenthesizedImportExpression) {
        const startLoc = this.state.startLoc;
        const isImport = this.match(79);
        this.state.canStartArrow = false;
        const base = this.parseExprAtom();
        if (isImport && base.type === "ImportExpression") {
          onUnparenthesizedImportExpression(base);
        }
        return this.parseSubscripts(base, startLoc, true);
      }
      parseExprAtom(refExpressionErrors) {
        let node;
        let decorators = null;
        const {
          type
        } = this.state;
        switch (type) {
          case 75:
            return this.parseSuper();
          case 79:
            node = this.startNode();
            this.next();
            if (this.match(12)) {
              return this.parseImportMetaPropertyOrPhaseCallOrSyncCall(node);
            }
            if (this.match(6)) {
              if (this.optionFlags & 1024) {
                return this.parseImportCall(node);
              } else {
                return this.finishNode(node, "Import");
              }
            } else {
              this.raise(Errors.UnsupportedImport, this.state.lastTokStartLoc);
              return this.finishNode(node, "Import");
            }
          case 74:
            node = this.startNode();
            this.next();
            return this.finishNode(node, "ThisExpression");
          case 86: {
            return this.parseDo(this.startNode(), false);
          }
          case 52:
          case 27: {
            this.readRegexp();
            return this.parseRegExpLiteral(this.state.value);
          }
          case 134:
            return this.parseNumericLiteral(this.state.value);
          case 135:
            return this.parseBigIntLiteral(this.state.value);
          case 133:
            return this.parseStringLiteral(this.state.value);
          case 80:
            return this.parseNullLiteral();
          case 81:
            return this.parseBooleanLiteral(true);
          case 82:
            return this.parseBooleanLiteral(false);
          case 6: {
            return this.parseParenAndDistinguishExpression(this.state.canStartArrow);
          }
          case 0: {
            return this.parseArrayLike(1, refExpressionErrors);
          }
          case 2: {
            return this.parseObjectLike(4, false, refExpressionErrors);
          }
          case 64:
            return this.parseFunctionOrFunctionSent();
          case 22:
            decorators = this.parseDecorators();
          case 76:
            return this.parseClass(this.maybeTakeDecorators(decorators, this.startNode()), false);
          case 73:
            return this.parseNewOrNewTarget();
          case 21:
          case 20:
            return this.parseTemplate(false);
          case 11: {
            node = this.startNode();
            this.next();
            node.object = null;
            const callee = node.callee = this.parseNoCallExpr((base) => {
              throw this.raise(Errors.UnsupportedBind, base);
            });
            if (callee.type === "MemberExpression") {
              return this.finishNode(node, "BindExpression");
            } else {
              throw this.raise(Errors.UnsupportedBind, callee);
            }
          }
          case 137: {
            this.raise(Errors.PrivateInExpectedIn, this.state.startLoc, {
              identifierName: this.state.value
            });
            return this.parsePrivateName();
          }
          case 29: {
            return this.parseTopicReferenceThenEqualsSign(50, "%");
          }
          case 28: {
            return this.parseTopicReferenceThenEqualsSign(40, "^");
          }
          case 33:
          case 34: {
            return this.parseTopicReference("hack");
          }
          case 40:
          case 50:
          case 23: {
            const pipeProposal = this.getPluginOption("pipelineOperator", "proposal");
            if (pipeProposal) {
              return this.parseTopicReference(pipeProposal);
            }
            throw this.unexpected();
          }
          case 43: {
            const lookaheadCh = this.input.codePointAt(this.nextTokenStart());
            if (isIdentifierStart(lookaheadCh) || lookaheadCh === 62) {
              this.expectOnePlugin(["jsx", "flow", "typescript"]);
            }
            throw this.unexpected();
          }
          default:
            if (tokenIsIdentifier(type)) {
              if (this.isContextual(126) && this.state.start !== this.classHeritageStart && this.lookaheadInLineCharCode() === 123) {
                return this.parseModuleExpression();
              }
              const {
                canStartArrow,
                containsEsc
              } = this.state;
              const id = this.parseIdentifier();
              if (!containsEsc && id.name === "async" && !this.canInsertSemicolon()) {
                const {
                  type: type2
                } = this.state;
                if (type2 === 64) {
                  this.resetPreviousNodeTrailingComments(id);
                  this.next();
                  return this.parseAsyncFunctionExpression(this.startNodeAtNode(id));
                } else if (tokenIsIdentifier(type2)) {
                  if (canStartArrow && this.lookaheadCharCode() === 61) {
                    return this.parseAsyncArrowUnaryFunction(this.startNodeAtNode(id));
                  } else {
                    return id;
                  }
                } else if (type2 === 86) {
                  this.resetPreviousNodeTrailingComments(id);
                  return this.parseDo(this.startNodeAtNode(id), true);
                }
              }
              if (canStartArrow && this.match(15) && !this.canInsertSemicolon()) {
                this.next();
                return this.parseArrowExpression(this.startNodeAtNode(id), [id], false);
              }
              return id;
            } else {
              throw this.unexpected();
            }
        }
      }
      parseTopicReferenceThenEqualsSign(topicTokenType, topicTokenValue) {
        const pipeProposal = this.getPluginOption("pipelineOperator", "proposal");
        if (pipeProposal) {
          this.state.type = topicTokenType;
          this.state.value = topicTokenValue;
          this.state.pos--;
          this.state.end--;
          this.state.endLoc = createPositionWithColumnOffset(this.state.endLoc, -1);
          return this.parseTopicReference(pipeProposal);
        }
        throw this.unexpected();
      }
      parseTopicReference(pipeProposal) {
        const node = this.startNode();
        const startLoc = this.state.startLoc;
        const tokenType = this.state.type;
        this.next();
        return this.finishTopicReference(node, startLoc, pipeProposal, tokenType);
      }
      finishTopicReference(node, startLoc, pipeProposal, tokenType) {
        if (this.testTopicReferenceConfiguration(pipeProposal, startLoc, tokenType)) {
          if (!this.topicReferenceIsAllowedInCurrentContext()) {
            this.raise(Errors.PipeTopicUnbound, startLoc);
          }
          this.registerTopicReference();
          return this.finishNode(node, "TopicReference");
        } else {
          throw this.raise(Errors.PipeTopicUnconfiguredToken, startLoc, {
            token: tokenLabelName(tokenType)
          });
        }
      }
      testTopicReferenceConfiguration(pipeProposal, startLoc, tokenType) {
        switch (pipeProposal) {
          case "hack": {
            return this.hasPlugin(["pipelineOperator", {
              topicToken: tokenLabelName(tokenType)
            }]);
          }
          default:
            throw this.raise(Errors.PipeTopicRequiresHackPipes, startLoc);
        }
      }
      parseAsyncArrowUnaryFunction(node) {
        this.prodParam.enter(functionFlags(true, this.prodParam.hasYield));
        const params = [this.parseIdentifier()];
        this.prodParam.exit();
        if (this.hasPrecedingLineBreak()) {
          this.raise(Errors.LineTerminatorBeforeArrow, this.state.curPosition());
        }
        this.expect(15);
        return this.parseArrowExpression(node, params, true);
      }
      parseDo(node, isAsync) {
        this.expectPlugin("doExpressions");
        if (isAsync) {
          this.expectPlugin("asyncDoExpressions");
        }
        node.async = isAsync;
        this.next();
        const oldLabels = this.state.labels;
        this.state.labels = [];
        if (isAsync) {
          this.expressionScope.enter(sharedExpressionScope);
          this.prodParam.enter(2);
          node.body = this.parseBlock();
          this.prodParam.exit();
          this.expressionScope.exit();
        } else {
          node.body = this.parseBlock();
        }
        this.state.labels = oldLabels;
        return this.finishNode(node, "DoExpression");
      }
      parseSuper() {
        const node = this.startNode();
        this.next();
        if (this.match(6) && !this.scope.allowDirectSuper) {
          this.raise(Errors.SuperNotAllowed, node);
        } else if (!this.scope.allowSuper) {
          this.raise(Errors.UnexpectedSuper, node);
        }
        if (!this.match(6) && !this.match(0) && !this.match(12)) {
          this.raise(Errors.UnsupportedSuper, node);
        }
        return this.finishNode(node, "Super");
      }
      parsePrivateName() {
        const node = this.startNode();
        const id = this.startNodeAt(createPositionWithColumnOffset(this.state.startLoc, 1));
        const name = this.state.value;
        this.next();
        node.id = this.createIdentifier(id, name);
        return this.finishNode(node, "PrivateName");
      }
      parseFunctionOrFunctionSent() {
        const node = this.startNode();
        this.next();
        if (this.prodParam.hasYield && this.match(12)) {
          const meta = this.createIdentifier(this.startNodeAtNode(node), "function");
          this.next();
          if (this.match(100)) {
            this.expectPlugin("functionSent");
          } else if (!this.hasPlugin("functionSent")) {
            this.unexpected();
          }
          return this.parseMetaProperty(node, meta, "sent");
        }
        return this.parseFunction(node);
      }
      parseMetaProperty(node, meta, propertyName) {
        node.meta = meta;
        const containsEsc = this.state.containsEsc;
        node.property = this.parseIdentifier(true);
        if (node.property.name !== propertyName || containsEsc) {
          this.raise(Errors.UnsupportedMetaProperty, node.property, {
            target: meta.name,
            onlyValidPropertyName: propertyName
          });
        }
        return this.finishNode(node, "MetaProperty");
      }
      parseImportMetaPropertyOrPhaseCallOrSyncCall(node) {
        this.next();
        if (this.isContextual(102) || this.isContextual(94)) {
          const isSource = this.match(102);
          this.expectPlugin(isSource ? "sourcePhaseImports" : "deferredImportEvaluation");
          this.next();
          node.phase = isSource ? "source" : "defer";
          return this.parseImportCall(node);
        } else if (this.isContextual(105)) {
          this.expectPlugin("importSync");
          this.next();
          node.sync = true;
          return this.parseImportCall(node);
        } else {
          const id = this.createIdentifierAt(this.startNodeAtNode(node), "import", this.state.lastTokStartLoc);
          if (this.isContextual(98)) {
            if (!this.inModule) {
              this.raise(Errors.ImportMetaOutsideModule, id);
            }
            this.sawUnambiguousESM = true;
          }
          return this.parseMetaProperty(node, id, "meta");
        }
      }
      parseLiteralAtNode(value, type, node) {
        this.addExtra(node, "rawValue", value);
        this.addExtra(node, "raw", this.input.slice(this.offsetToSourcePos(node.start), this.state.end));
        node.value = value;
        this.next();
        return this.finishNode(node, type);
      }
      parseLiteral(value, type) {
        const node = this.startNode();
        return this.parseLiteralAtNode(value, type, node);
      }
      parseStringLiteral(value) {
        return this.parseLiteral(value, "StringLiteral");
      }
      parseNumericLiteral(value) {
        return this.parseLiteral(value, "NumericLiteral");
      }
      parseBigIntLiteral(value) {
        let bigInt;
        try {
          bigInt = BigInt(value);
        } catch {
          bigInt = null;
        }
        const node = this.parseLiteral(bigInt, "BigIntLiteral");
        return node;
      }
      parseRegExpLiteral(value) {
        const node = this.startNode();
        this.addExtra(node, "raw", this.input.slice(this.offsetToSourcePos(node.start), this.state.end));
        node.pattern = value.pattern;
        node.flags = value.flags;
        this.next();
        return this.finishNode(node, "RegExpLiteral");
      }
      parseBooleanLiteral(value) {
        const node = this.startNode();
        node.value = value;
        this.next();
        return this.finishNode(node, "BooleanLiteral");
      }
      parseNullLiteral() {
        const node = this.startNode();
        this.next();
        return this.finishNode(node, "NullLiteral");
      }
      parseParenAndDistinguishExpression(canStartArrow) {
        const startLoc = this.state.startLoc;
        let val;
        this.next();
        this.expressionScope.enter(newArrowHeadScope());
        const innerStartLoc = this.state.startLoc;
        const exprList = [];
        const refExpressionErrors = new ExpressionErrors();
        let first = true;
        let spreadStartLoc;
        let optionalCommaStartLoc;
        while (!this.match(7)) {
          if (first) {
            first = false;
          } else {
            this.expect(8, refExpressionErrors.optionalParametersLoc === null ? null : refExpressionErrors.optionalParametersLoc);
            if (this.match(7)) {
              optionalCommaStartLoc = this.state.startLoc;
              break;
            }
          }
          if (this.match(17)) {
            const spreadNodeStartLoc = this.state.startLoc;
            spreadStartLoc = this.state.startLoc;
            exprList.push(this.parseParenItem(this.parseRestBinding(), spreadNodeStartLoc));
            if (!this.checkCommaAfterRest(41)) {
              break;
            }
          } else {
            exprList.push(this.parseMaybeAssignAllowInOrVoidPattern(7, refExpressionErrors, true));
          }
        }
        const innerEndLoc = this.state.lastTokEndLoc;
        this.expect(7);
        let arrowNode;
        if (canStartArrow && this.shouldParseArrow(exprList) && (arrowNode = this.parseArrow(this.startNodeAt(startLoc)))) {
          this.checkDestructuringPrivate(refExpressionErrors);
          this.expressionScope.validateAsPattern();
          this.expressionScope.exit();
          this.parseArrowExpression(arrowNode, exprList, false);
          return arrowNode;
        }
        this.expressionScope.exit();
        if (!exprList.length) {
          this.unexpected(this.state.lastTokStartLoc);
        }
        if (optionalCommaStartLoc) this.unexpected(optionalCommaStartLoc);
        if (spreadStartLoc) this.unexpected(spreadStartLoc);
        this.checkExpressionErrors(refExpressionErrors, true);
        this.toReferencedList(exprList, true);
        if (exprList.length > 1) {
          val = this.startNodeAt(innerStartLoc);
          val.expressions = exprList;
          this.finishNode(val, "SequenceExpression");
          this.resetEndLocation(val, innerEndLoc);
        } else {
          val = exprList[0];
        }
        return this.wrapParenthesis(startLoc, val);
      }
      wrapParenthesis(startLoc, expression) {
        if (!(this.optionFlags & 2048)) {
          this.addExtra(expression, "parenthesized", true);
          this.addExtra(expression, "parenStart", startLoc.index);
          this.takeSurroundingComments(expression, startLoc.index, this.state.lastTokEndLoc.index);
          return expression;
        }
        const parenExpression = this.startNodeAt(startLoc);
        parenExpression.expression = expression;
        return this.finishNode(parenExpression, "ParenthesizedExpression");
      }
      shouldParseArrow(params) {
        return !this.canInsertSemicolon();
      }
      parseArrow(node) {
        if (this.eat(15)) {
          return node;
        }
      }
      parseParenItem(node, startLoc) {
        return node;
      }
      parseNewOrNewTarget() {
        const node = this.startNode();
        const isClassHeritageStart = this.state.start === this.classHeritageStart;
        this.next();
        if (isClassHeritageStart) this.classHeritageStart = this.state.start;
        if (this.match(12)) {
          const meta = this.createIdentifier(this.startNodeAtNode(node), "new");
          this.next();
          const metaProp = this.parseMetaProperty(node, meta, "target");
          if (!this.scope.allowNewTarget) {
            this.raise(Errors.UnexpectedNewTarget, metaProp);
          }
          return metaProp;
        }
        return this.parseNew(node);
      }
      parseNew(node) {
        this.parseNewCallee(node);
        if (this.eat(6)) {
          const args = this.parseExprList(7);
          this.toReferencedList(args);
          node.arguments = args;
        } else {
          node.arguments = [];
        }
        return this.finishNode(node, "NewExpression");
      }
      parseNewCallee(node) {
        const callee = this.parseNoCallExpr((base) => {
          this.raise(Errors.ImportCallNotNewExpression, base, base);
        });
        node.callee = callee;
        if (callee.type === "Import") {
          this.raise(Errors.ImportCallNotNewExpression, callee);
        }
        if (callee.type === "Super") {
          this.raise(Errors.SuperCallNotNewExpression, callee);
        }
      }
      parseTemplateElement(isTagged) {
        const {
          start,
          startLoc,
          end,
          value
        } = this.state;
        const elemStart = start + 1;
        const elem = this.startNodeAt(createPositionWithColumnOffset(startLoc, 1));
        if (value === null) {
          if (!isTagged) {
            this.raise(Errors.InvalidEscapeSequenceTemplate, createPositionWithColumnOffset(this.state.firstInvalidTemplateEscapePos, 1));
          }
        }
        const isTail = this.match(20);
        const endOffset = isTail ? -1 : -2;
        const elemEnd = end + endOffset;
        elem.value = {
          raw: this.input.slice(elemStart, elemEnd).replace(/\r\n?/g, "\n"),
          cooked: value === null ? null : value.slice(1, endOffset)
        };
        elem.tail = isTail;
        this.next();
        const finishedNode = this.finishNode(elem, "TemplateElement");
        this.resetEndLocation(finishedNode, createPositionWithColumnOffset(this.state.lastTokEndLoc, endOffset));
        return finishedNode;
      }
      parseTemplate(isTagged) {
        const node = this.startNode();
        let curElt = this.parseTemplateElement(isTagged);
        const quasis = [curElt];
        const substitutions = [];
        while (!curElt.tail) {
          substitutions.push(this.parseTemplateSubstitution());
          this.readTemplateContinuation();
          quasis.push(curElt = this.parseTemplateElement(isTagged));
        }
        node.expressions = substitutions;
        node.quasis = quasis;
        return this.finishNode(node, "TemplateLiteral");
      }
      parseTemplateSubstitution() {
        return this.parseExpression();
      }
      parseObjectLike(close, isPattern, refExpressionErrors) {
        let sawProto = false;
        let first = true;
        const node = this.startNode();
        node.properties = [];
        this.next();
        while (!this.match(close)) {
          if (first) {
            first = false;
          } else {
            this.expect(8);
            if (this.match(close)) {
              this.addTrailingCommaExtraToNode(node);
              break;
            }
          }
          let prop;
          if (isPattern) {
            prop = this.parseBindingProperty();
          } else {
            prop = this.parsePropertyDefinition(refExpressionErrors);
            sawProto = this.checkProto(prop, sawProto, refExpressionErrors);
          }
          node.properties.push(prop);
        }
        this.next();
        const type = isPattern ? "ObjectPattern" : "ObjectExpression";
        return this.finishNode(node, type);
      }
      addTrailingCommaExtraToNode(node) {
        this.addExtra(node, "trailingComma", this.state.lastTokStartLoc.index);
        this.addExtra(node, "trailingCommaLoc", this.state.lastTokStartLoc, false);
      }
      maybeAsyncOrAccessorProp(prop) {
        return !prop.computed && prop.key.type === "Identifier" && (this.isLiteralPropertyName() || this.match(0) || this.match(51));
      }
      parsePropertyDefinition(refExpressionErrors) {
        const decorators = [];
        const decoratorsStartLoc = this.state.startLoc;
        if (this.match(22)) {
          if (this.hasPlugin("decorators")) {
            this.raise(Errors.UnsupportedPropertyDecorator, decoratorsStartLoc);
          }
          while (this.match(22)) {
            decorators.push(this.parseDecorator());
          }
        }
        if (this.match(17)) {
          if (decorators.length) this.unexpected();
          return this.parseSpread();
        }
        const prop = this.startNodeAt(decoratorsStartLoc);
        let isAsync = false;
        let isAccessor = false;
        if (decorators.length) {
          prop.decorators = decorators;
        }
        prop.method = false;
        const startLoc = this.state.startLoc;
        let isGenerator = this.eat(51);
        this.parsePropertyNamePrefixOperator(prop);
        const containsEsc = this.state.containsEsc;
        this.parsePropertyName(prop, refExpressionErrors);
        if (!isGenerator && !containsEsc && this.maybeAsyncOrAccessorProp(prop)) {
          const {
            key
          } = prop;
          const keyName = key.name;
          if (keyName === "async" && !this.hasPrecedingLineBreak()) {
            isAsync = true;
            this.resetPreviousNodeTrailingComments(key);
            isGenerator = this.eat(51);
            this.parsePropertyName(prop);
          }
          if (keyName === "get" || keyName === "set") {
            isAccessor = true;
            this.resetPreviousNodeTrailingComments(key);
            prop.kind = keyName;
            if (this.match(51)) {
              isGenerator = true;
              this.raise(Errors.AccessorIsGenerator, this.state.curPosition(), {
                kind: keyName
              });
              this.next();
            }
            this.parsePropertyName(prop);
          }
        }
        return this.parseObjPropValue(prop, startLoc, isGenerator, isAsync, false, isAccessor, refExpressionErrors);
      }
      getGetterSetterExpectedParamCount(method) {
        return method.kind === "get" ? 0 : 1;
      }
      getObjectOrClassMethodParams(method) {
        return method.params;
      }
      checkGetterSetterParams(method) {
        const paramCount = this.getGetterSetterExpectedParamCount(method);
        const params = this.getObjectOrClassMethodParams(method);
        if (params.length !== paramCount) {
          this.raise(method.kind === "get" ? Errors.BadGetterArity : Errors.BadSetterArity, method);
        }
        if (method.kind === "set" && params[params.length - 1]?.type === "RestElement") {
          this.raise(Errors.BadSetterRestParameter, method);
        }
      }
      parseObjectMethod(prop, isGenerator, isAsync, isPattern, isAccessor) {
        if (isAccessor) {
          const finishedProp = this.parseMethod(prop, isGenerator, false, false, false, "ObjectMethod");
          this.checkGetterSetterParams(finishedProp);
          return finishedProp;
        }
        if (isAsync || isGenerator || this.match(6)) {
          if (isPattern) this.unexpected();
          prop.kind = "method";
          prop.method = true;
          return this.parseMethod(prop, isGenerator, isAsync, false, false, "ObjectMethod");
        }
      }
      parseObjectProperty(prop, startLoc, isPattern, refExpressionErrors) {
        prop.shorthand = false;
        if (this.eat(10)) {
          prop.value = isPattern ? this.parseMaybeDefault(this.state.startLoc) : this.parseMaybeAssignAllowInOrVoidPattern(4, refExpressionErrors);
          return this.finishObjectProperty(prop);
        }
        if (!prop.computed && prop.key.type === "Identifier") {
          this.checkReservedWord(prop.key.name, prop.key.start, true, false);
          if (isPattern) {
            prop.value = this.parseMaybeDefault(startLoc, this.cloneIdentifier(prop.key));
          } else if (this.match(25)) {
            const shorthandAssignLoc = this.state.startLoc;
            if (refExpressionErrors != null) {
              if (refExpressionErrors.shorthandAssignLoc === null) {
                refExpressionErrors.shorthandAssignLoc = shorthandAssignLoc;
              }
            } else {
              this.raise(Errors.InvalidCoverInitializedName, shorthandAssignLoc);
            }
            prop.value = this.parseMaybeDefault(startLoc, this.cloneIdentifier(prop.key));
          } else {
            prop.value = this.cloneIdentifier(prop.key);
          }
          prop.shorthand = true;
          return this.finishObjectProperty(prop);
        }
      }
      finishObjectProperty(node) {
        return this.finishNode(node, "ObjectProperty");
      }
      parseObjPropValue(prop, startLoc, isGenerator, isAsync, isPattern, isAccessor, refExpressionErrors) {
        const node = this.parseObjectMethod(prop, isGenerator, isAsync, isPattern, isAccessor) || this.parseObjectProperty(prop, startLoc, isPattern, refExpressionErrors);
        if (!node) this.unexpected();
        return node;
      }
      parsePropertyName(prop, refExpressionErrors) {
        if (this.eat(0)) {
          prop.computed = true;
          prop.key = this.parseMaybeAssignAllowIn();
          this.expect(1);
        } else {
          const {
            type,
            value
          } = this.state;
          let key;
          if (tokenIsKeywordOrIdentifier(type)) {
            key = this.parseIdentifier(true);
          } else {
            switch (type) {
              case 134:
                key = this.parseNumericLiteral(value);
                break;
              case 133:
                key = this.parseStringLiteral(value);
                break;
              case 135:
                key = this.parseBigIntLiteral(value);
                break;
              case 137: {
                const privateKeyLoc = this.state.startLoc;
                if (refExpressionErrors != null) {
                  if (refExpressionErrors.privateKeyLoc === null) {
                    refExpressionErrors.privateKeyLoc = privateKeyLoc;
                  }
                } else {
                  this.raise(Errors.UnexpectedPrivateField, privateKeyLoc);
                }
                key = this.parsePrivateName();
                break;
              }
              default:
                throw this.unexpected();
            }
          }
          prop.key = key;
          if (type !== 137) {
            prop.computed = false;
          }
        }
      }
      initFunction(node, isAsync) {
        node.id = null;
        node.generator = false;
        node.async = isAsync;
      }
      parseMethod(node, isGenerator, isAsync, isConstructor, allowDirectSuper, type, inClassScope = false) {
        this.initFunction(node, isAsync);
        node.generator = isGenerator;
        this.scope.enter(514 | 16 | (inClassScope ? 576 : 0) | (allowDirectSuper ? 32 : 0));
        this.prodParam.enter(functionFlags(isAsync, node.generator));
        this.parseFunctionParams(node, isConstructor);
        const finishedNode = this.parseFunctionBodyAndFinish(node, type, true);
        this.prodParam.exit();
        this.scope.exit();
        return finishedNode;
      }
      parseArrayLike(close, refExpressionErrors) {
        const node = this.startNode();
        this.next();
        node.elements = this.parseExprList(close, true, refExpressionErrors, node);
        return this.finishNode(node, "ArrayExpression");
      }
      parseArrowExpression(node, params, isAsync, trailingCommaLoc) {
        this.scope.enter(514 | 4);
        let flags = functionFlags(isAsync, false);
        const hasBlockBody = this.match(2);
        if (!hasBlockBody) {
          flags |= this.prodParam.currentFlags() & (8 | 16);
        }
        this.prodParam.enter(flags);
        this.initFunction(node, isAsync);
        if (params) {
          this.setArrowFunctionParameters(node, params, trailingCommaLoc);
        }
        this.parseFunctionBody(node, true);
        if (hasBlockBody) {
          this.state.regExpAllowedAt = this.state.lastTokEndLoc.index;
        }
        this.prodParam.exit();
        this.scope.exit();
        return this.finishNode(node, "ArrowFunctionExpression");
      }
      setArrowFunctionParameters(node, params, trailingCommaLoc) {
        this.toAssignableList(params, trailingCommaLoc, false);
        node.params = params;
      }
      parseFunctionBodyAndFinish(node, type, isMethod = false) {
        this.parseFunctionBody(node, false, isMethod);
        return this.finishNode(node, type);
      }
      parseFunctionBody(node, allowExpression, isMethod = false) {
        const isExpression = allowExpression && !this.match(2);
        this.expressionScope.enter(sharedExpressionScope);
        if (isExpression) {
          node.body = this.parseMaybeAssign();
          this.checkParams(node, false, allowExpression, false);
        } else {
          const oldStrict = this.state.strict;
          const oldLabels = this.state.labels;
          this.state.labels = [];
          this.prodParam.enter(this.prodParam.currentFlags() | 4);
          if (this.match(2)) {
            const body = this.startNode();
            this.state.strictErrors.clear();
            this.next();
            const hasStrictModeDirective = this.parseBlockBody(body, true, false, 4);
            const nonSimple = !this.isSimpleParamList(node.params);
            if (hasStrictModeDirective && nonSimple) {
              this.raise(Errors.IllegalLanguageModeDirective, (node.kind === "method" || node.kind === "constructor") && !!node.key ? this.optionFlags & 256 ? node.key.loc.end : node.key : node);
            }
            const strictModeChanged = !oldStrict && this.state.strict;
            this.checkParams(node, !this.state.strict && !allowExpression && !isMethod && !nonSimple, allowExpression, strictModeChanged);
            if (node.id) {
              this.checkStrictBindReservedWord(node.id, 65, strictModeChanged);
            }
            if (!oldStrict) {
              this.setStrict(false);
            }
            this.next();
            node.body = this.finishNode(body, "BlockStatement");
          } else {
            node.body = this.parseBlock(false);
          }
          this.prodParam.exit();
          this.state.labels = oldLabels;
        }
        this.expressionScope.exit();
      }
      isSimpleParameter(node) {
        return node.type === "Identifier";
      }
      isSimpleParamList(params) {
        for (let i = 0, len = params.length; i < len; i++) {
          if (!this.isSimpleParameter(params[i])) return false;
        }
        return true;
      }
      checkParams(node, allowDuplicates, isArrowFunction, strictModeChanged = true) {
        const checkClashes = !allowDuplicates && /* @__PURE__ */ new Set();
        const formalParameters = {
          type: "FormalParameters"
        };
        for (const param of node.params) {
          this.checkLVal(param, formalParameters, 5, checkClashes, strictModeChanged);
        }
      }
      parseExprList(close, allowEmpty, refExpressionErrors, nodeForExtra) {
        const elts = [];
        let first = true;
        while (!this.eat(close)) {
          if (first) {
            first = false;
          } else {
            this.expect(8);
            if (this.match(close)) {
              if (nodeForExtra) {
                this.addTrailingCommaExtraToNode(nodeForExtra);
              }
              this.next();
              break;
            }
          }
          const elt = this.parseExprListItem(close, allowEmpty, refExpressionErrors);
          if (elt !== null || allowEmpty) elts.push(elt);
        }
        return elts;
      }
      parseExprListItem(close, allowEmpty, refExpressionErrors, allowPlaceholder) {
        let elt;
        if (this.match(8)) {
          if (!allowEmpty) {
            this.raise(Errors.UnexpectedToken, this.state.curPosition(), {
              unexpected: ","
            });
          }
          elt = null;
        } else if (this.match(17)) {
          const spreadNodeStartLoc = this.state.startLoc;
          elt = this.parseParenItem(this.parseSpread(refExpressionErrors), spreadNodeStartLoc);
        } else if (this.match(13)) {
          this.expectPlugin("partialApplication");
          if (!allowPlaceholder) {
            this.raise(Errors.UnexpectedArgumentPlaceholder, this.state.startLoc);
          }
          const node = this.startNode();
          this.next();
          elt = this.finishNode(node, "ArgumentPlaceholder");
        } else {
          elt = this.parseMaybeAssignAllowInOrVoidPattern(close, refExpressionErrors, true);
        }
        return elt;
      }
      parseIdentifier(liberal) {
        const node = this.startNode();
        const name = this.parseIdentifierName(liberal);
        return this.createIdentifier(node, name);
      }
      createIdentifier(node, name) {
        node.name = name;
        if (this.optionFlags & 256) {
          node.loc.identifierName = name;
        }
        return this.finishNode(node, "Identifier");
      }
      createIdentifierAt(node, name, endLoc) {
        node.name = name;
        if (this.optionFlags & 256) {
          node.loc.identifierName = name;
        }
        return this.finishNodeAt(node, "Identifier", endLoc);
      }
      parseIdentifierName(liberal) {
        let name;
        const {
          start,
          type
        } = this.state;
        if (tokenIsKeywordOrIdentifier(type)) {
          name = this.state.value;
        } else {
          this.unexpected();
        }
        const tokenIsKeyword2 = tokenKeywordOrIdentifierIsKeyword(type);
        if (liberal) {
          if (tokenIsKeyword2) {
            this.replaceToken(131);
          }
        } else {
          this.setLoc(this.state.startLoc);
          this.checkReservedWord(name, this.sourceToOffsetPos(start), tokenIsKeyword2, false);
        }
        this.next();
        return name;
      }
      checkReservedWord(word, startLoc, checkKeywords, isBinding) {
        if (word.length > 10) {
          return;
        }
        if (!canBeReservedWord(word)) {
          return;
        }
        if (checkKeywords && isKeyword(word)) {
          this.raise(Errors.UnexpectedKeyword, startLoc, {
            keyword: word
          });
          return;
        }
        const reservedTest = !this.state.strict ? isReservedWord : isBinding ? isStrictBindReservedWord : isStrictReservedWord;
        if (reservedTest(word, this.inModule)) {
          this.raise(Errors.UnexpectedReservedWord, startLoc, {
            reservedWord: word
          });
          return;
        } else if (word === "yield") {
          if (this.prodParam.hasYield) {
            this.raise(Errors.YieldBindingIdentifier, startLoc);
            return;
          }
        } else if (word === "await") {
          if (this.prodParam.hasAwait) {
            this.raise(Errors.AwaitBindingIdentifier, startLoc);
            return;
          }
          if (this.scope.inStaticBlock) {
            this.raise(Errors.AwaitBindingIdentifierInStaticBlock, startLoc);
            return;
          }
          this.expressionScope.recordAsyncArrowParametersError(startLoc);
        } else if (word === "arguments") {
          if (this.scope.inClassAndNotInNonArrowFunction) {
            this.raise(Errors.ArgumentsInClass, startLoc);
            return;
          }
        }
      }
      recordAwaitIfAllowed(unambiguous = false) {
        const isAwaitAllowed = this.prodParam.hasAwait;
        if (isAwaitAllowed && this.prodParam.allowsTopLevelAwait) {
          this.state.hasTopLevelAwait = true;
          if (unambiguous && !(this.optionFlags & 1)) {
            this.sawUnambiguousESM = true;
          }
        }
        return isAwaitAllowed;
      }
      parseAwait(startLoc, soloAwait) {
        const startIndex = startLoc.index;
        const node = this.startNodeAt(startLoc);
        this.expressionScope.recordParameterInitializerError(Errors.AwaitExpressionFormalParameter, startIndex);
        if (this.eat(51)) {
          this.raise(Errors.ObsoleteAwaitStar, startLoc);
        }
        if (this.prodParam.allowsTopLevelAwait && !(this.optionFlags & 1)) {
          if (this.isAmbiguousPrefixOrIdentifier()) {
            this.ambiguousScriptDifferentAst = true;
          } else {
            this.sawUnambiguousESM = true;
          }
        }
        if (!soloAwait) {
          this.state.canStartArrow = false;
          node.argument = this.parseMaybeUnary(null, true);
        }
        return this.finishNode(node, "AwaitExpression");
      }
      isAmbiguousPrefixOrIdentifier() {
        if (this.hasPrecedingLineBreak()) return true;
        const {
          type
        } = this.state;
        return type === 49 || type === 6 || type === 0 || tokenIsTemplate(type) || type === 99 && !this.state.containsEsc || type === 136 || type === 52 || this.hasPlugin("v8intrinsic") && type === 50;
      }
      parseYield(startLoc) {
        const node = this.startNodeAt(startLoc);
        this.expressionScope.recordParameterInitializerError(Errors.YieldInParameter, startLoc.index);
        let delegating = false;
        let argument = null;
        if (!this.hasPrecedingLineBreak()) {
          delegating = this.eat(51);
          switch (this.state.type) {
            case 9:
            case 138:
            case 4:
            case 7:
            case 1:
            case 5:
            case 10:
            case 8:
              if (!delegating) break;
            case 54:
              if (this.options.annexB && !delegating) break;
            default:
              argument = this.parseMaybeAssign();
          }
        }
        if (!argument) {
          this.state.regExpAllowedAt = this.state.lastTokEndLoc.index;
        }
        node.delegate = delegating;
        node.argument = argument;
        return this.finishNode(node, "YieldExpression");
      }
      parseImportCall(node) {
        this.expect(6);
        const args = this.parseCallExpressionArguments();
        if (args.length === 0 || args.length > 2) {
          this.raise(Errors.ImportCallArity, node, node);
        } else {
          for (const arg of args) {
            if (arg.type === "SpreadElement") {
              this.raise(Errors.ImportCallSpreadArgument, arg, node);
            }
          }
        }
        node.source = args[0];
        node.options = args[1] ?? null;
        return this.finishNode(node, "ImportExpression");
      }
      withTopicBindingContext(callback) {
        const oldInHackPipelineBody = this.state.inHackPipelineBody;
        this.state.inHackPipelineBody = true;
        const oldSeenTopicReference = this.state.seenTopicReference;
        this.state.seenTopicReference = false;
        try {
          return callback();
        } finally {
          this.state.inHackPipelineBody = oldInHackPipelineBody;
          this.state.seenTopicReference = oldSeenTopicReference;
        }
      }
      enterAllowIn() {
        const flags = this.prodParam.currentFlags();
        const prodParamToSet = (8 | 16) & ~flags;
        if (prodParamToSet) {
          this.prodParam.enter(flags | 8 | 16);
          return true;
        }
        return false;
      }
      enterDisallowIn() {
        const flags = this.prodParam.currentFlags();
        const prodParamToClear = 8 & flags;
        const prodParamToSet = 16 & ~flags;
        if (prodParamToClear || prodParamToSet) {
          this.prodParam.enter(flags & -9 | 16);
          return true;
        }
        return false;
      }
      registerTopicReference() {
        this.state.seenTopicReference = true;
      }
      topicReferenceIsAllowedInCurrentContext() {
        return this.state.inHackPipelineBody;
      }
      topicReferenceWasUsedInCurrentContext() {
        return this.state.seenTopicReference;
      }
      parseFSharpPipelineBody(prec) {
        const startLoc = this.state.startLoc;
        this.prodParam.enter(this.prodParam.currentFlags() & -17);
        let ret;
        if (this.isContextual(93) && this.recordAwaitIfAllowed()) {
          this.next();
          ret = this.parseAwait(startLoc, true);
          const nextOp = this.state.type;
          if (nextOp !== 35 && this.isBinaryOperator(nextOp)) {
            this.raise(Errors.PipelineUnparenthesized, startLoc);
          }
        } else {
          this.state.canStartArrow = true;
          ret = this.parseExprOp(this.parseMaybeUnaryOrPrivate(), startLoc, prec);
        }
        this.prodParam.exit();
        return ret;
      }
      parseModuleExpression() {
        this.expectPlugin("moduleBlocks");
        const node = this.startNode();
        this.next();
        if (!this.match(2)) {
          this.unexpected(null, 2);
        }
        const program = this.startNodeAt(this.state.endLoc);
        this.next();
        const revertScopes = this.initializeScopes(true);
        this.enterInitialScopes();
        const outerSawUnambiguousESM = this.sawUnambiguousESM;
        try {
          node.body = this.parseProgram(program, 4, "module");
        } finally {
          this.sawUnambiguousESM = outerSawUnambiguousESM;
          revertScopes();
        }
        return this.finishNode(node, "ModuleExpression");
      }
      parseVoidPattern(refExpressionErrors) {
        this.expectPlugin("discardBinding");
        const node = this.startNode();
        if (refExpressionErrors != null) {
          refExpressionErrors.voidPatternLoc = this.state.startLoc;
        }
        this.next();
        return this.finishNode(node, "VoidPattern");
      }
      parseMaybeAssignAllowInOrVoidPattern(close, refExpressionErrors, isParenItem) {
        if (refExpressionErrors != null && this.match(84)) {
          const nextCode = this.lookaheadCharCode();
          if (nextCode === 44 || nextCode === (close === 1 ? 93 : close === 4 ? 125 : 41) || nextCode === 61) {
            return this.parseMaybeDefault(this.state.startLoc, this.parseVoidPattern(refExpressionErrors));
          }
        }
        return this.parseMaybeAssignAllowIn(refExpressionErrors, isParenItem);
      }
      parsePropertyNamePrefixOperator(prop) {
      }
    };
    loopLabel = {
      kind: 1
    };
    switchLabel = {
      kind: 2
    };
    loneSurrogate = /[\uD800-\uDFFF]/u;
    keywordRelationalOperator = /in(?:stanceof)?/y;
    keywordLikeWord = /[a-z]{2,10}/y;
    StatementParser = class extends ExpressionParser {
      parseTopLevel(file, program) {
        file.program = this.parseProgram(program, 138, this.options.sourceType === "module" ? "module" : "script");
        file.comments = this.comments;
        if (this.optionFlags & 512) {
          file.tokens = createExportedTokens(this.tokens);
        }
        return this.finishNode(file, "File");
      }
      parseProgram(program, end, sourceType) {
        program.sourceType = sourceType;
        program.interpreter = this.parseInterpreterDirective();
        const oldStrict = this.state.strict;
        this.parseBlockBody(program, true, true, end);
        if (!oldStrict) {
          this.setStrict(false);
        }
        this.next();
        if (this.inModule) {
          if (!(this.optionFlags & 64) && this.scope.undefinedExports.size > 0) {
            for (const [localName, at] of Array.from(this.scope.undefinedExports)) {
              this.raise(Errors.ModuleExportUndefined, at, {
                localName
              });
            }
          }
          this.addExtra(program, "topLevelAwait", this.state.hasTopLevelAwait);
        }
        let finishedProgram;
        if (end === 138) {
          finishedProgram = this.finishNode(program, "Program");
        } else {
          finishedProgram = this.finishNodeAt(program, "Program", createPositionWithColumnOffset(this.state.startLoc, -1));
        }
        return finishedProgram;
      }
      stmtToDirective(stmt) {
        const directive = this.castNodeTo(stmt, "Directive");
        const directiveLiteral = this.castNodeTo(stmt.expression, "DirectiveLiteral");
        const expressionValue = directiveLiteral.value;
        const raw = this.input.slice(this.offsetToSourcePos(directiveLiteral.start), this.offsetToSourcePos(directiveLiteral.end));
        const val = directiveLiteral.value = raw.slice(1, -1);
        this.addExtra(directiveLiteral, "raw", raw);
        this.addExtra(directiveLiteral, "rawValue", val);
        this.addExtra(directiveLiteral, "expressionValue", expressionValue);
        directive.value = directiveLiteral;
        delete stmt.expression;
        return directive;
      }
      parseInterpreterDirective() {
        if (!this.match(24)) {
          return null;
        }
        const node = this.startNode();
        node.value = this.state.value;
        this.next();
        return this.finishNode(node, "InterpreterDirective");
      }
      isLet() {
        if (!this.isContextual(97)) {
          return false;
        }
        return this.hasFollowingBindingAtom();
      }
      isUsing() {
        if (!this.isContextual(106)) {
          return false;
        }
        return this.nextTokenIsIdentifierOnSameLine();
      }
      isForUsing() {
        if (!this.isContextual(106)) {
          return false;
        }
        const next = this.nextTokenInLineStart();
        const nextCh = this.codePointAtPos(next);
        if (this.isUnparsedContextual(next, "of")) {
          const nextCharAfterOf = this.lookaheadCharCodeSince(next + 2);
          if (nextCharAfterOf !== 61 && nextCharAfterOf !== 58 && nextCharAfterOf !== 59) {
            return false;
          }
        }
        if (this.chStartsBindingIdentifier(nextCh, next) || this.isUnparsedContextual(next, "void")) {
          return true;
        }
        return false;
      }
      nextTokenIsIdentifierOnSameLine() {
        const next = this.nextTokenInLineStart();
        const nextCh = this.codePointAtPos(next);
        return this.chStartsBindingIdentifier(nextCh, next);
      }
      isAwaitUsing() {
        if (!this.isContextual(93)) {
          return false;
        }
        let next = this.nextTokenInLineStart();
        if (this.isUnparsedContextual(next, "using")) {
          next = this.nextTokenInLineStartSince(next + 5);
          const nextCh = this.codePointAtPos(next);
          if (this.chStartsBindingIdentifier(nextCh, next)) {
            return true;
          }
        }
        return false;
      }
      chStartsBindingIdentifier(ch, pos) {
        if (isIdentifierStart(ch)) {
          keywordRelationalOperator.lastIndex = pos;
          if (keywordRelationalOperator.test(this.input)) {
            const endCh = this.codePointAtPos(keywordRelationalOperator.lastIndex);
            if (!isIdentifierChar(endCh) && endCh !== 92) {
              return false;
            }
          }
          return true;
        } else if (ch === 92) {
          return true;
        } else {
          return false;
        }
      }
      isReservedWordOnNewLineAfterLet(pos) {
        if (!hasNewLine(this.input, this.state.end, pos)) {
          return false;
        }
        keywordLikeWord.lastIndex = pos;
        if (!keywordLikeWord.test(this.input)) {
          return false;
        }
        const end = keywordLikeWord.lastIndex;
        const endCh = this.codePointAtPos(end);
        if (isIdentifierChar(endCh) || endCh === 92) {
          return false;
        }
        const word = this.input.slice(pos, end);
        return isKeyword(word) || isReservedWord(word, false);
      }
      chStartsBindingPattern(ch) {
        return ch === 91 || ch === 123;
      }
      hasFollowingBindingAtom() {
        const next = this.nextTokenStart();
        const nextCh = this.codePointAtPos(next);
        return this.chStartsBindingPattern(nextCh) || this.chStartsBindingIdentifier(nextCh, next);
      }
      hasInLineFollowingBindingIdentifierOrBrace() {
        const next = this.nextTokenInLineStart();
        const nextCh = this.codePointAtPos(next);
        return nextCh === 123 || this.chStartsBindingIdentifier(nextCh, next);
      }
      recordUsingIfAllowed() {
        if (this.scope.inTopLevel) {
          this.sawUnambiguousESM = true;
          return this.scope.inModule;
        }
        return !this.scope.inBareCaseStatement;
      }
      parseModuleItem() {
        return this.parseStatementLike(1 | 2 | 4 | 8);
      }
      parseStatementListItem() {
        return this.parseStatementLike(2 | 4 | (!this.options.annexB || this.state.strict ? 0 : 8));
      }
      parseStatementOrSloppyAnnexBFunctionDeclaration(allowLabeledFunction = false) {
        let flags = 0;
        if (this.options.annexB && !this.state.strict) {
          flags |= 4;
          if (allowLabeledFunction) {
            flags |= 8;
          }
        }
        return this.parseStatementLike(flags);
      }
      parseStatement() {
        return this.parseStatementLike(0);
      }
      parseStatementLike(flags) {
        let decorators = null;
        if (this.match(22)) {
          decorators = this.parseDecorators(true);
        }
        return this.parseStatementContent(flags, decorators);
      }
      parseStatementContent(flags, decorators) {
        const startType = this.state.type;
        const node = this.startNode();
        const allowDeclaration = !!(flags & 2);
        const allowFunctionDeclaration = !!(flags & 4);
        const topLevel = flags & 1;
        switch (startType) {
          case 56:
            return this.parseBreakContinueStatement(node, true);
          case 59:
            return this.parseBreakContinueStatement(node, false);
          case 60:
            return this.parseDebuggerStatement(node);
          case 86:
            return this.parseDoWhileStatement(node);
          case 87:
            return this.parseForStatement(node);
          case 64:
            if (this.lookaheadCharCode() === 46) break;
            if (!allowFunctionDeclaration) {
              this.raise(this.state.strict ? Errors.StrictFunction : this.options.annexB ? Errors.SloppyFunctionAnnexB : Errors.SloppyFunction, this.state.startLoc);
            }
            return this.parseFunctionStatement(node, false, flags);
          case 76:
            if (!allowDeclaration) this.unexpected();
            return this.parseClass(this.maybeTakeDecorators(decorators, node), true);
          case 104:
            if (!this.state.containsEsc && this.nextTokenIsIdentifierOnSameLine()) {
              this.expectPlugin("structs");
              if (!allowDeclaration) this.unexpected();
              return this.parseStructDeclaration(node, false);
            }
            break;
          case 65:
            return this.parseIfStatement(node);
          case 66:
            return this.parseReturnStatement(node);
          case 67:
            return this.parseSwitchStatement(node);
          case 68:
            return this.parseThrowStatement(node);
          case 69:
            return this.parseTryStatement(node);
          case 93:
            if (this.isAwaitUsing()) {
              if (!this.recordUsingIfAllowed()) {
                this.raise(Errors.UnexpectedUsingDeclaration, node);
              } else if (!allowDeclaration) {
                this.raise(Errors.UnexpectedLexicalDeclaration, node);
              } else if (!this.recordAwaitIfAllowed(true)) {
                this.raise(Errors.AwaitUsingNotInAsyncContext, node);
              }
              this.next();
              return this.parseVarStatement(node, "await using");
            }
            break;
          case 106:
            if (this.state.containsEsc || !this.hasInLineFollowingBindingIdentifierOrBrace()) {
              break;
            }
            if (!this.recordUsingIfAllowed()) {
              this.raise(Errors.UnexpectedUsingDeclaration, this.state.startLoc);
            } else if (!allowDeclaration) {
              this.raise(Errors.UnexpectedLexicalDeclaration, this.state.startLoc);
            }
            return this.parseVarStatement(node, "using");
          case 97: {
            if (this.state.containsEsc) {
              break;
            }
            const next = this.nextTokenStart();
            const nextCh = this.codePointAtPos(next);
            if (nextCh !== 91) {
              if (!allowDeclaration && this.hasFollowingLineBreak()) break;
              if (!this.chStartsBindingIdentifier(nextCh, next) && nextCh !== 123) {
                break;
              }
              if (this.isReservedWordOnNewLineAfterLet(next)) break;
            }
          }
          case 71: {
            if (!allowDeclaration) {
              this.raise(Errors.UnexpectedLexicalDeclaration, this.state.startLoc);
            }
          }
          case 70: {
            const kind = this.state.value;
            return this.parseVarStatement(node, kind);
          }
          case 88:
            return this.parseWhileStatement(node);
          case 72:
            return this.parseWithStatement(node);
          case 2:
            return this.parseBlock();
          case 9:
            return this.parseEmptyStatement(node);
          case 79: {
            const nextTokenCharCode = this.lookaheadCharCode();
            if (nextTokenCharCode === 40 || nextTokenCharCode === 46) {
              break;
            }
          }
          case 78: {
            if (!(this.optionFlags & 8) && !topLevel) {
              this.raise(Errors.UnexpectedImportExport, this.state.startLoc);
            }
            this.next();
            let result;
            if (startType === 79) {
              result = this.parseImport(node);
            } else {
              result = this.parseExport(node, decorators);
            }
            this.assertModuleNodeAllowed(result);
            return result;
          }
          default: {
            if (this.isAsyncFunction()) {
              if (!allowDeclaration) {
                this.raise(Errors.AsyncFunctionInSingleStatementContext, this.state.startLoc);
              }
              this.next();
              return this.parseFunctionStatement(node, true, flags);
            }
          }
        }
        const maybeName = this.state.value;
        if (startType === 89 && this.lookahead().type === 10) {
          const label = this.parseIdentifier(true);
          this.next();
          return this.parseLabeledStatement(node, maybeName, label, flags);
        }
        const expr = this.parseExpression();
        if (tokenIsIdentifier(startType) && expr.type === "Identifier" && this.eat(10)) {
          return this.parseLabeledStatement(node, maybeName, expr, flags);
        } else {
          return this.parseExpressionStatement(node, expr, flags);
        }
      }
      assertModuleNodeAllowed(node) {
        if (!(this.optionFlags & 8) && !this.inModule) {
          this.raise(Errors.ImportOutsideModule, node);
        }
      }
      maybeTakeDecorators(maybeDecorators, classNode, exportNode) {
        if (maybeDecorators) {
          if (classNode.decorators?.length) {
            this.raise(Errors.DecoratorsBeforeAfterExport, classNode.decorators[0]);
            classNode.decorators.unshift(...maybeDecorators);
          } else {
            classNode.decorators = maybeDecorators;
          }
          this.resetStartLocationFromNode(classNode, maybeDecorators[0]);
          if (exportNode) this.resetStartLocationFromNode(exportNode, classNode);
        }
        return classNode;
      }
      canHaveLeadingDecorator() {
        return this.match(76);
      }
      parseDecorators(allowExport) {
        const decorators = [];
        do {
          decorators.push(this.parseDecorator());
        } while (this.match(22));
        if (this.match(78)) {
          if (!allowExport) {
            this.unexpected();
          }
        } else if (!this.canHaveLeadingDecorator()) {
          throw this.raise(Errors.UnexpectedLeadingDecorator, this.state.startLoc);
        }
        return decorators;
      }
      parseDecorator() {
        this.expectOnePlugin(["decorators", "decorators-legacy"]);
        const node = this.startNode();
        this.next();
        if (this.hasPlugin("decorators")) {
          const startLoc = this.state.startLoc;
          let expr;
          if (this.match(6)) {
            const startLoc2 = this.state.startLoc;
            this.next();
            expr = this.parseExpression();
            this.expect(7);
            expr = this.wrapParenthesis(startLoc2, expr);
            const paramsStartLoc = this.state.startLoc;
            node.expression = this.parseMaybeDecoratorArguments(expr, startLoc2);
            if (node.expression !== expr) {
              this.raise(Errors.DecoratorArgumentsOutsideParentheses, paramsStartLoc);
            }
          } else {
            expr = this.parseIdentifier(false);
            while (this.eat(12)) {
              const node2 = this.startNodeAt(startLoc);
              node2.object = expr;
              if (this.match(137)) {
                this.classScope.usePrivateName(this.state.value, this.state.startLoc);
                node2.property = this.parsePrivateName();
              } else {
                node2.property = this.parseIdentifier(true);
              }
              node2.computed = false;
              expr = this.finishNode(node2, "MemberExpression");
            }
            node.expression = this.parseMaybeDecoratorArguments(expr, startLoc);
          }
        } else {
          this.state.canStartArrow = false;
          node.expression = this.parseExprSubscripts();
        }
        return this.finishNode(node, "Decorator");
      }
      parseMaybeDecoratorArguments(expr, startLoc) {
        if (this.eat(6)) {
          const node = this.startNodeAt(startLoc);
          node.callee = expr;
          node.arguments = this.parseCallExpressionArguments();
          this.toReferencedList(node.arguments);
          return this.finishNode(node, "CallExpression");
        }
        return expr;
      }
      parseBreakContinueStatement(node, isBreak) {
        this.next();
        if (this.isLineTerminator()) {
          node.label = null;
        } else {
          node.label = this.parseIdentifier(this.match(89));
          this.semicolon();
        }
        this.verifyBreakContinue(node, isBreak);
        return this.finishNode(node, isBreak ? "BreakStatement" : "ContinueStatement");
      }
      verifyBreakContinue(node, isBreak) {
        let i;
        for (i = 0; i < this.state.labels.length; ++i) {
          const lab = this.state.labels[i];
          if (node.label == null || lab.name === node.label.name) {
            if (lab.kind != null && (isBreak || lab.kind === 1)) {
              break;
            }
            if (node.label && isBreak) break;
          }
        }
        if (i === this.state.labels.length) {
          const type = isBreak ? "BreakStatement" : "ContinueStatement";
          this.raise(Errors.IllegalBreakContinue, node, {
            type
          });
        }
      }
      parseDebuggerStatement(node) {
        this.next();
        this.semicolon();
        return this.finishNode(node, "DebuggerStatement");
      }
      parseHeaderExpression() {
        this.expect(6);
        const val = this.parseExpression();
        this.expect(7);
        return val;
      }
      parseDoWhileStatement(node) {
        this.next();
        this.state.labels.push(loopLabel);
        node.body = this.parseStatement();
        this.state.labels.pop();
        this.expect(88);
        node.test = this.parseHeaderExpression();
        this.eat(9);
        return this.finishNode(node, "DoWhileStatement");
      }
      parseForStatement(node) {
        this.next();
        this.state.labels.push(loopLabel);
        let awaitAt = null;
        if (this.isContextual(93) && this.recordAwaitIfAllowed(true)) {
          awaitAt = this.state.startLoc;
          this.next();
        }
        this.scope.enter(0);
        this.expect(6);
        if (this.match(9)) {
          if (awaitAt !== null) {
            this.unexpected(awaitAt);
          }
          return this.parseFor(node, null);
        }
        const startsWithLet = this.isContextual(97);
        {
          const startsWithAwaitUsing = this.isAwaitUsing();
          const starsWithUsingDeclaration = startsWithAwaitUsing || this.isForUsing();
          const isLetOrUsing = startsWithLet && this.hasFollowingBindingAtom() || starsWithUsingDeclaration;
          if (this.match(70) || this.match(71) || isLetOrUsing) {
            const initNode = this.startNode();
            let kind;
            if (startsWithAwaitUsing) {
              kind = "await using";
              if (!this.recordAwaitIfAllowed(true)) {
                this.raise(Errors.AwaitUsingNotInAsyncContext, this.state.startLoc);
              }
              this.next();
            } else {
              kind = this.state.value;
            }
            this.next();
            this.parseVar(initNode, true, kind);
            const init2 = this.finishNode(initNode, "VariableDeclaration");
            const isForIn = this.match(54);
            if (isForIn && starsWithUsingDeclaration) {
              this.raise(Errors.ForInUsing, init2);
            }
            if ((isForIn || this.isContextual(99)) && init2.declarations.length === 1) {
              return this.parseForX(node, init2, awaitAt);
            }
            if (awaitAt !== null) {
              this.unexpected(awaitAt);
            }
            return this.parseFor(node, init2);
          }
        }
        const startsWithAsync = this.isContextual(92);
        const refExpressionErrors = new ExpressionErrors();
        const init = this.parseExpression(true, refExpressionErrors);
        const isForOf = this.isContextual(99);
        if (isForOf) {
          if (startsWithLet) {
            this.raise(Errors.ForOfLet, init);
          }
          if (awaitAt === null && startsWithAsync && init.type === "Identifier") {
            this.raise(Errors.ForOfAsync, init);
          }
        }
        if (isForOf || this.match(54)) {
          this.checkDestructuringPrivate(refExpressionErrors);
          this.toAssignable(init, true);
          const type = isForOf ? "ForOfStatement" : "ForInStatement";
          this.checkLVal(init, {
            type
          });
          return this.parseForX(node, init, awaitAt);
        } else {
          this.checkExpressionErrors(refExpressionErrors, true);
        }
        if (awaitAt !== null) {
          this.unexpected(awaitAt);
        }
        return this.parseFor(node, init);
      }
      parseFunctionStatement(node, isAsync, statementFlags) {
        this.next();
        let flags = 1 | (isAsync ? 8 : 0);
        if (!(statementFlags & 2) && statementFlags & 4) {
          flags |= 16;
          if (!(statementFlags & 8)) {
            flags |= 2;
          }
        }
        return this.parseFunction(node, flags);
      }
      parseIfStatement(node) {
        this.next();
        node.test = this.parseHeaderExpression();
        node.consequent = this.parseStatementOrSloppyAnnexBFunctionDeclaration();
        node.alternate = this.eat(62) ? this.parseStatementOrSloppyAnnexBFunctionDeclaration() : null;
        return this.finishNode(node, "IfStatement");
      }
      parseReturnStatement(node) {
        if (!this.prodParam.hasReturn) {
          this.raise(Errors.IllegalReturn, this.state.startLoc);
        }
        this.next();
        if (this.isLineTerminator()) {
          node.argument = null;
        } else {
          node.argument = this.parseExpression();
          this.semicolon();
        }
        return this.finishNode(node, "ReturnStatement");
      }
      parseSwitchStatement(node) {
        this.next();
        node.discriminant = this.parseHeaderExpression();
        const cases = node.cases = [];
        this.expect(2);
        this.state.labels.push(switchLabel);
        this.scope.enter(256);
        let cur;
        for (let sawDefault; !this.match(4); ) {
          if (this.match(57) || this.match(61)) {
            const isCase = this.match(57);
            if (cur) this.finishNode(cur, "SwitchCase");
            cases.push(cur = this.startNode());
            cur.consequent = [];
            this.next();
            if (isCase) {
              cur.test = this.parseExpression();
            } else {
              if (sawDefault) {
                this.raise(Errors.MultipleDefaultsInSwitch, this.state.lastTokStartLoc);
              }
              sawDefault = true;
              cur.test = null;
            }
            this.expect(10);
          } else {
            if (cur) {
              cur.consequent.push(this.parseStatementListItem());
            } else {
              this.unexpected();
            }
          }
        }
        this.scope.exit();
        if (cur) this.finishNode(cur, "SwitchCase");
        this.next();
        this.state.labels.pop();
        return this.finishNode(node, "SwitchStatement");
      }
      parseThrowStatement(node) {
        this.next();
        if (this.hasPrecedingLineBreak()) {
          this.raise(Errors.NewlineAfterThrow, this.state.lastTokEndLoc);
        }
        node.argument = this.parseExpression();
        this.semicolon();
        return this.finishNode(node, "ThrowStatement");
      }
      parseCatchClauseParam() {
        const param = this.parseBindingAtom();
        this.scope.enter(this.options.annexB && param.type === "Identifier" ? 8 : 0);
        this.checkLVal(param, {
          type: "CatchClause"
        }, 9);
        return param;
      }
      parseTryStatement(node) {
        this.next();
        node.block = this.parseBlock();
        node.handler = null;
        if (this.match(58)) {
          const clause = this.startNode();
          this.next();
          if (this.match(6)) {
            this.expect(6);
            clause.param = this.parseCatchClauseParam();
            this.expect(7);
          } else {
            clause.param = null;
            this.scope.enter(0);
          }
          clause.body = this.parseBlock(false);
          this.scope.exit();
          node.handler = this.finishNode(clause, "CatchClause");
        }
        node.finalizer = this.eat(63) ? this.parseBlock() : null;
        if (!node.handler && !node.finalizer) {
          this.raise(Errors.NoCatchOrFinally, node);
        }
        return this.finishNode(node, "TryStatement");
      }
      parseVarStatement(node, kind, allowMissingInitializer = false) {
        this.next();
        this.parseVar(node, false, kind, allowMissingInitializer);
        this.semicolon();
        return this.finishNode(node, "VariableDeclaration");
      }
      parseWhileStatement(node) {
        this.next();
        node.test = this.parseHeaderExpression();
        this.state.labels.push(loopLabel);
        node.body = this.parseStatement();
        this.state.labels.pop();
        return this.finishNode(node, "WhileStatement");
      }
      parseWithStatement(node) {
        if (this.state.strict) {
          this.raise(Errors.StrictWith, this.state.startLoc);
        }
        this.next();
        node.object = this.parseHeaderExpression();
        node.body = this.parseStatement();
        return this.finishNode(node, "WithStatement");
      }
      parseEmptyStatement(node) {
        this.next();
        return this.finishNode(node, "EmptyStatement");
      }
      parseLabeledStatement(node, maybeName, expr, flags) {
        for (const label of this.state.labels) {
          if (label.name === maybeName) {
            this.raise(Errors.LabelRedeclaration, expr, {
              labelName: maybeName
            });
            break;
          }
        }
        const kind = tokenIsLoop(this.state.type) ? 1 : this.match(67) ? 2 : null;
        for (let i = this.state.labels.length - 1; i >= 0; i--) {
          const label = this.state.labels[i];
          if (label.statementStart === node.start) {
            label.statementStart = this.sourceToOffsetPos(this.state.start);
            label.kind = kind;
          } else {
            break;
          }
        }
        this.state.labels.push({
          name: maybeName,
          kind,
          statementStart: this.sourceToOffsetPos(this.state.start)
        });
        node.body = flags & 8 ? this.parseStatementOrSloppyAnnexBFunctionDeclaration(true) : this.parseStatement();
        this.state.labels.pop();
        node.label = expr;
        return this.finishNode(node, "LabeledStatement");
      }
      parseExpressionStatement(node, expr, _flags) {
        node.expression = expr;
        this.semicolon();
        return this.finishNode(node, "ExpressionStatement");
      }
      parseBlock(createNewLexicalScope = true) {
        const node = this.startNode();
        this.expect(2);
        if (createNewLexicalScope) {
          this.scope.enter(0);
        }
        this.parseBlockBody(node, false, false, 4);
        this.next();
        if (createNewLexicalScope) {
          this.scope.exit();
        }
        return this.finishNode(node, "BlockStatement");
      }
      isValidDirective(stmt) {
        return stmt.type === "ExpressionStatement" && stmt.expression.type === "StringLiteral" && !stmt.expression.extra.parenthesized;
      }
      parseBlockBody(node, allowDirectives, topLevel, end) {
        const body = node.body = [];
        const directives = node.directives = [];
        return this.parseBlockOrModuleBlockBody(body, allowDirectives ? directives : void 0, topLevel, end);
      }
      parseBlockOrModuleBlockBody(body, directives, topLevel, end) {
        let hasStrictModeDirective = false;
        let parsedNonDirective = false;
        while (!this.match(end)) {
          const stmt = topLevel ? this.parseModuleItem() : this.parseStatementListItem();
          if (directives && !parsedNonDirective) {
            if (this.isValidDirective(stmt)) {
              const directive = this.stmtToDirective(stmt);
              directives.push(directive);
              if (!hasStrictModeDirective && directive.value.value === "use strict") {
                hasStrictModeDirective = true;
                this.setStrict(true);
              }
              continue;
            }
            parsedNonDirective = true;
            this.state.strictErrors.clear();
          }
          body.push(stmt);
        }
        return hasStrictModeDirective;
      }
      parseFor(node, init) {
        node.init = init;
        this.semicolon(false);
        node.test = this.match(9) ? null : this.parseExpression();
        this.semicolon(false);
        node.update = this.match(7) ? null : this.parseExpression();
        this.expect(7);
        node.body = this.parseStatement();
        this.scope.exit();
        this.state.labels.pop();
        return this.finishNode(node, "ForStatement");
      }
      parseForX(node, init, awaitAt) {
        const isForIn = this.match(54);
        this.next();
        if (isForIn) {
          if (awaitAt !== null) this.unexpected(awaitAt);
        } else {
          node.await = awaitAt !== null;
        }
        if (init.type === "VariableDeclaration" && init.declarations[0].init != null && (!isForIn || !this.options.annexB || this.state.strict || init.kind !== "var" || init.declarations[0].id.type !== "Identifier")) {
          this.raise(Errors.ForInOfLoopInitializer, init, {
            type: isForIn ? "ForInStatement" : "ForOfStatement"
          });
        }
        if (init.type === "AssignmentPattern") {
          this.raise(Errors.InvalidLhs, init, {
            ancestor: {
              type: "ForStatement"
            }
          });
        }
        node.left = init;
        node.right = isForIn ? this.parseExpression() : this.parseMaybeAssignAllowIn();
        this.expect(7);
        node.body = this.parseStatement();
        this.scope.exit();
        this.state.labels.pop();
        return this.finishNode(node, isForIn ? "ForInStatement" : "ForOfStatement");
      }
      parseVar(node, isFor, kind, allowMissingInitializer = false) {
        const declarations = node.declarations = [];
        node.kind = kind;
        for (; ; ) {
          const decl = this.startNode();
          this.parseVarId(decl, kind);
          decl.init = !this.eat(25) ? null : isFor ? this.parseMaybeAssignDisallowIn() : this.parseMaybeAssignAllowIn();
          if (decl.init === null && !allowMissingInitializer && !(isFor && declarations.length === 0 && (this.match(54) || this.isContextual(99)))) {
            if (decl.id.type !== "Identifier") {
              this.raise(Errors.DeclarationMissingInitializer, this.state.lastTokEndLoc, {
                kind: "destructuring"
              });
            } else if (kind === "const" || kind === "using" || kind === "await using") {
              this.raise(Errors.DeclarationMissingInitializer, this.state.lastTokEndLoc, {
                kind
              });
            }
          }
          declarations.push(this.finishNode(decl, "VariableDeclarator"));
          if (!this.eat(8)) break;
        }
        return node;
      }
      parseVarId(decl, kind) {
        const id = this.parseBindingAtom();
        if (kind === "using" || kind === "await using") {
          if (id.type === "ArrayPattern" || id.type === "ObjectPattern") {
            this.raise(Errors.UsingDeclarationHasBindingPattern, id);
          }
        } else {
          if (id.type === "VoidPattern") {
            this.raise(Errors.UnexpectedVoidPattern, id);
          }
        }
        this.checkLVal(id, {
          type: "VariableDeclarator"
        }, kind === "var" ? 5 : 8201);
        decl.id = id;
      }
      parseAsyncFunctionExpression(node) {
        return this.parseFunction(node, 8);
      }
      parseFunction(node, flags = 0) {
        const isDeclaration = !!(flags & 1);
        const requireId = isDeclaration && !(flags & 4);
        const isAsync = !!(flags & 8);
        this.initFunction(node, isAsync);
        if (this.match(51)) {
          if (flags & 16) {
            this.raise(Errors.GeneratorInSingleStatementContext, this.state.startLoc);
          }
          this.next();
          node.generator = true;
        }
        if (isDeclaration) {
          node.id = this.parseFunctionId(requireId);
        }
        this.scope.enter(514);
        this.prodParam.enter(functionFlags(isAsync, node.generator));
        if (!isDeclaration && tokenIsIdentifier(this.state.type)) {
          this.expressionScope.enter(sharedExpressionScope);
          node.id = this.parseFunctionId();
          this.expressionScope.exit();
        }
        this.parseFunctionParams(node, false);
        this.parseFunctionBodyAndFinish(node, isDeclaration ? "FunctionDeclaration" : "FunctionExpression");
        this.prodParam.exit();
        this.scope.exit();
        if (isDeclaration && !(flags & 2)) {
          this.registerFunctionStatementId(node);
        }
        return node;
      }
      parseFunctionId(requireId) {
        return requireId || tokenIsIdentifier(this.state.type) ? this.parseIdentifier() : null;
      }
      parseFunctionParams(node, isConstructor) {
        this.expect(6);
        this.expressionScope.enter(parameterDeclarationScope);
        node.params = this.parseBindingList(7, 41, 2 | (isConstructor ? 4 : 0));
        this.expressionScope.exit();
      }
      registerFunctionStatementId(node) {
        if (!node.id) return;
        this.scope.declareName(node.id.name, !this.options.annexB || this.state.strict || node.generator || node.async ? this.scope.treatFunctionsAsVar ? 5 : 8201 : 17, node.id.start);
      }
      parseClass(node, isStatement, optionalId) {
        this.next();
        const oldStrict = this.state.strict;
        this.state.strict = true;
        this.parseClassId(node, isStatement, optionalId);
        this.parseClassSuper(node);
        node.body = this.parseClassBody(!!node.superClass, oldStrict);
        return this.finishNode(node, isStatement ? "ClassDeclaration" : "ClassExpression");
      }
      isClassProperty() {
        return this.match(25) || this.match(9) || this.match(4) || this.match(22) && this.hasPrecedingLineBreak();
      }
      isClassMethod() {
        return this.match(6);
      }
      nameIsConstructor(key) {
        return key.type === "Identifier" && key.name === "constructor" || key.type === "StringLiteral" && key.value === "constructor";
      }
      isNonstaticConstructor(method) {
        return !method.computed && !method.static && this.nameIsConstructor(method.key);
      }
      parseClassBody(hadSuperClass, oldStrict) {
        this.classScope.enter();
        const state = {
          hadConstructor: false,
          hadSuperClass
        };
        let decorators = [];
        const classBody = this.startNode();
        classBody.body = [];
        this.expect(2);
        while (!this.match(4)) {
          if (this.eat(9)) {
            if (decorators.length > 0) {
              throw this.raise(Errors.DecoratorSemicolon, this.state.lastTokEndLoc);
            }
            continue;
          }
          if (this.match(22)) {
            decorators.push(this.parseDecorator());
            continue;
          }
          const member = this.startNode();
          if (decorators.length) {
            member.decorators = decorators;
            this.resetStartLocationFromNode(member, decorators[0]);
            decorators = [];
          }
          this.parseClassMember(classBody, member, state);
        }
        this.state.strict = oldStrict;
        this.next();
        if (decorators.length) {
          throw this.raise(Errors.TrailingDecorator, this.state.startLoc);
        }
        this.classScope.exit();
        return this.finishNode(classBody, "ClassBody");
      }
      parseClassMemberFromModifier(classBody, member) {
        const key = this.parseIdentifier(true);
        if (this.isClassMethod()) {
          const method = member;
          method.kind = "method";
          method.computed = false;
          method.key = key;
          method.static = false;
          this.pushClassMethod(classBody, method, false, false, false, false);
          return true;
        } else if (this.isClassProperty()) {
          const prop = member;
          prop.computed = false;
          prop.key = key;
          prop.static = false;
          classBody.body.push(this.parseClassProperty(prop));
          return true;
        }
        this.resetPreviousNodeTrailingComments(key);
        return false;
      }
      parseClassMember(classBody, member, state) {
        const isStatic = this.isContextual(103);
        if (isStatic) {
          if (this.parseClassMemberFromModifier(classBody, member)) {
            return;
          }
          if (this.eat(2)) {
            this.parseClassStaticBlock(classBody, member);
            return;
          }
        }
        this.parseClassMemberWithIsStatic(classBody, member, state, isStatic);
      }
      parseClassMemberWithIsStatic(classBody, member, state, isStatic) {
        const publicMethod = member;
        const privateMethod = member;
        const publicProp = member;
        const privateProp = member;
        const accessorProp = member;
        const method = publicMethod;
        const publicMember = publicMethod;
        member.static = isStatic;
        this.parsePropertyNamePrefixOperator(member);
        if (this.eat(51)) {
          method.kind = "method";
          const isPrivateName = this.match(137);
          this.parseClassElementName(method);
          this.parsePostMemberNameModifiers(method);
          if (isPrivateName) {
            this.pushClassPrivateMethod(classBody, privateMethod, true, false);
            return;
          }
          if (this.isNonstaticConstructor(publicMethod)) {
            this.raise(Errors.ConstructorIsGenerator, publicMethod.key);
          }
          this.pushClassMethod(classBody, publicMethod, true, false, false, false);
          return;
        }
        const isContextual = !this.state.containsEsc && tokenIsIdentifier(this.state.type);
        const key = this.parseClassElementName(member);
        const maybeContextualKw = isContextual ? key.name : null;
        const isPrivate = this.isPrivateName(key);
        const maybeQuestionTokenStartLoc = this.state.startLoc;
        this.parsePostMemberNameModifiers(publicMember);
        if (this.isClassMethod()) {
          method.kind = "method";
          if (isPrivate) {
            this.pushClassPrivateMethod(classBody, privateMethod, false, false);
            return;
          }
          const isConstructor = this.isNonstaticConstructor(publicMethod);
          let allowsDirectSuper = false;
          if (isConstructor) {
            publicMethod.kind = "constructor";
            if (publicMethod.decorators && publicMethod.decorators.length > 0) {
              this.raise(Errors.DecoratorConstructor, member);
            }
            if (state.hadConstructor && !this.hasPlugin("typescript")) {
              this.raise(Errors.DuplicateConstructor, key);
            }
            if (isConstructor && this.hasPlugin("typescript") && member.override) {
              this.raise(Errors.OverrideOnConstructor, key);
            }
            state.hadConstructor = true;
            allowsDirectSuper = state.hadSuperClass;
          }
          this.pushClassMethod(classBody, publicMethod, false, false, isConstructor, allowsDirectSuper);
        } else if (this.isClassProperty()) {
          if (isPrivate) {
            this.pushClassPrivateProperty(classBody, privateProp);
          } else {
            this.pushClassProperty(classBody, publicProp);
          }
        } else if (maybeContextualKw === "async" && !this.isLineTerminator()) {
          this.resetPreviousNodeTrailingComments(key);
          const isGenerator = this.eat(51);
          if (publicMember.optional) {
            this.unexpected(maybeQuestionTokenStartLoc);
          }
          method.kind = "method";
          const isPrivate2 = this.match(137);
          this.parseClassElementName(method);
          this.parsePostMemberNameModifiers(publicMember);
          if (isPrivate2) {
            this.pushClassPrivateMethod(classBody, privateMethod, isGenerator, true);
          } else {
            if (this.isNonstaticConstructor(publicMethod)) {
              this.raise(Errors.ConstructorIsAsync, publicMethod.key);
            }
            this.pushClassMethod(classBody, publicMethod, isGenerator, true, false, false);
          }
        } else if ((maybeContextualKw === "get" || maybeContextualKw === "set") && !(this.match(51) && this.isLineTerminator())) {
          this.resetPreviousNodeTrailingComments(key);
          method.kind = maybeContextualKw;
          const isPrivate2 = this.match(137);
          this.parseClassElementName(publicMethod);
          if (isPrivate2) {
            this.pushClassPrivateMethod(classBody, privateMethod, false, false);
          } else {
            if (this.isNonstaticConstructor(publicMethod)) {
              this.raise(Errors.ConstructorIsAccessor, publicMethod.key);
            }
            this.pushClassMethod(classBody, publicMethod, false, false, false, false);
          }
          this.checkGetterSetterParams(publicMethod);
        } else if (maybeContextualKw === "accessor" && !this.isLineTerminator()) {
          this.expectPlugin("decoratorAutoAccessors");
          this.resetPreviousNodeTrailingComments(key);
          const isPrivate2 = this.match(137);
          this.parseClassElementName(publicProp);
          this.pushClassAccessorProperty(classBody, accessorProp, isPrivate2);
        } else if (this.isLineTerminator()) {
          if (isPrivate) {
            this.pushClassPrivateProperty(classBody, privateProp);
          } else {
            this.pushClassProperty(classBody, publicProp);
          }
        } else {
          this.unexpected();
        }
      }
      parseClassElementName(member) {
        const {
          type,
          value
        } = this.state;
        if ((type === 131 || type === 133) && member.static && value === "prototype") {
          this.raise(Errors.StaticPrototype, this.state.startLoc);
        }
        if (type === 137) {
          if (value === "constructor") {
            this.raise(Errors.ConstructorClassPrivateField, this.state.startLoc);
          }
          const key = this.parsePrivateName();
          member.key = key;
          return key;
        }
        this.parsePropertyName(member);
        return member.key;
      }
      parseClassStaticBlock(classBody, member) {
        this.scope.enter(576 | 128 | 16);
        const oldLabels = this.state.labels;
        this.state.labels = [];
        this.prodParam.enter(0);
        const body = member.body = [];
        this.parseBlockOrModuleBlockBody(body, void 0, false, 4);
        this.next();
        this.prodParam.exit();
        this.scope.exit();
        this.state.labels = oldLabels;
        classBody.body.push(this.finishNode(member, "StaticBlock"));
        if (member.decorators?.length) {
          this.raise(Errors.DecoratorStaticBlock, member);
        }
      }
      pushClassProperty(classBody, prop) {
        if (!prop.computed && this.nameIsConstructor(prop.key)) {
          this.raise(Errors.ConstructorClassField, prop.key);
        }
        classBody.body.push(this.parseClassProperty(prop));
      }
      pushClassPrivateProperty(classBody, prop) {
        const node = this.parseClassPrivateProperty(prop);
        classBody.body.push(node);
        this.classScope.declarePrivateName(this.getPrivateNameSV(node.key), 0, node.key.start);
      }
      pushClassAccessorProperty(classBody, prop, isPrivate) {
        if (!isPrivate && !prop.computed && this.nameIsConstructor(prop.key)) {
          this.raise(Errors.ConstructorClassField, prop.key);
        }
        const node = this.parseClassAccessorProperty(prop);
        classBody.body.push(node);
        if (isPrivate) {
          this.classScope.declarePrivateName(this.getPrivateNameSV(node.key), 0, node.key.start);
        }
      }
      pushClassMethod(classBody, method, isGenerator, isAsync, isConstructor, allowsDirectSuper) {
        classBody.body.push(this.parseMethod(method, isGenerator, isAsync, isConstructor, allowsDirectSuper, "ClassMethod", true));
      }
      pushClassPrivateMethod(classBody, method, isGenerator, isAsync) {
        const node = this.parseMethod(method, isGenerator, isAsync, false, false, "ClassPrivateMethod", true);
        classBody.body.push(node);
        const kind = node.kind === "get" ? node.static ? 6 : 2 : node.kind === "set" ? node.static ? 5 : 1 : 0;
        this.declareClassPrivateMethodInScope(node, kind);
      }
      declareClassPrivateMethodInScope(node, kind) {
        this.classScope.declarePrivateName(this.getPrivateNameSV(node.key), kind, node.key.start);
      }
      parsePostMemberNameModifiers(methodOrProp) {
      }
      parseClassPrivateProperty(node) {
        this.parseInitializer(node);
        this.semicolon();
        return this.finishNode(node, "ClassPrivateProperty");
      }
      parseClassProperty(node) {
        this.parseInitializer(node);
        this.semicolon();
        return this.finishNode(node, "ClassProperty");
      }
      parseClassAccessorProperty(node) {
        this.parseInitializer(node);
        this.semicolon();
        return this.finishNode(node, "ClassAccessorProperty");
      }
      parseInitializer(node) {
        this.scope.enter(576 | 16);
        this.expressionScope.enter(sharedExpressionScope);
        this.prodParam.enter(0);
        node.value = this.eat(25) ? this.parseMaybeAssignAllowIn() : null;
        this.expressionScope.exit();
        this.prodParam.exit();
        this.scope.exit();
      }
      parseClassId(node, isStatement, optionalId, bindingType = 8331) {
        if (tokenIsIdentifier(this.state.type)) {
          node.id = this.parseIdentifier();
          this.checkStrictBindReservedWord(node.id, bindingType);
          if (isStatement) {
            this.declareNameFromIdentifier(node.id, bindingType);
          }
        } else {
          if (optionalId || !isStatement) {
            node.id = null;
          } else {
            throw this.raise(Errors.MissingClassName, this.state.startLoc);
          }
        }
      }
      parseClassSuper(node) {
        if (this.eat(77)) {
          this.state.canStartArrow = false;
          this.classHeritageStart = this.state.start;
          node.superClass = this.parseExprSubscripts();
        } else {
          node.superClass = null;
        }
      }
      parseStructDeclaration(node, optionalId) {
        this.next();
        const oldStrict = this.state.strict;
        this.state.strict = true;
        this.parseClassId(node, true, optionalId);
        this.parseClassSuper(node);
        node.body = this.parseStructBody(!!node.superClass, oldStrict);
        return this.finishNode(node, "StructDeclaration");
      }
      parseStructBody(hadSuperClass, oldStrict) {
        this.classScope.enter();
        const state = {
          hadConstructor: false,
          hadSuperClass
        };
        const structBody = this.startNode();
        structBody.body = [];
        this.expect(2);
        while (!this.match(4)) {
          if (this.eat(9)) {
            continue;
          }
          const member = this.startNode();
          this.parseClassMember(structBody, member, state);
        }
        this.state.strict = oldStrict;
        this.next();
        this.classScope.exit();
        return this.finishNode(structBody, "StructBody");
      }
      parseExport(node, decorators) {
        const maybeDefaultIdentifier = this.parseMaybeImportPhase(node, true);
        const hasDefault = this.maybeParseExportDefaultSpecifier(node, maybeDefaultIdentifier);
        const parseAfterDefault = !hasDefault || this.eat(8);
        const hasStar = parseAfterDefault && this.eatExportStar(node);
        const hasNamespace = hasStar && this.maybeParseExportNamespaceSpecifier(node);
        const parseAfterNamespace = parseAfterDefault && !hasNamespace;
        if (hasStar && !hasNamespace) {
          if (hasDefault) this.unexpected();
          if (decorators) {
            throw this.raise(Errors.UnsupportedDecoratorExport, node);
          }
          if (node.phase === "defer") {
            this.raise(Errors.DeferExportInvalidAll, node);
          }
          this.parseExportFrom(node, true);
          this.sawUnambiguousESM = true;
          return this.finishNode(node, "ExportAllDeclaration");
        }
        const hasSpecifiers = parseAfterNamespace && this.maybeParseExportNamedSpecifiers(node);
        const isFromRequired = hasDefault || hasStar || node.phase === "defer" || hasSpecifiers && node.specifiers[0]?.type === "ExportNamespaceSpecifier";
        if (hasDefault && parseAfterDefault && !hasStar && !hasSpecifiers) {
          this.unexpected(null, 2);
        }
        let hasDeclaration;
        if (isFromRequired || hasSpecifiers) {
          hasDeclaration = false;
          if (decorators) {
            throw this.raise(Errors.UnsupportedDecoratorExport, node);
          }
          this.parseExportFrom(node, isFromRequired);
        } else {
          hasDeclaration = this.maybeParseExportDeclaration(node);
        }
        if (isFromRequired || hasSpecifiers || hasDeclaration) {
          const node2 = node;
          this.checkNamedExport(node2, !!node2.source);
          if (node2.declaration?.type === "ClassDeclaration") {
            this.maybeTakeDecorators(decorators, node2.declaration, node2);
          } else if (decorators) {
            throw this.raise(Errors.UnsupportedDecoratorExport, node);
          }
          if (this.hasPlugin("deferredReexports")) node2.phase ??= null;
          this.sawUnambiguousESM = true;
          return this.finishNode(node2, "ExportNamedDeclaration");
        }
        if (this.eat(61)) {
          const node2 = node;
          const decl = this.parseExportDefaultExpression();
          node2.declaration = decl;
          if (decl.type === "ClassDeclaration") {
            this.maybeTakeDecorators(decorators, decl, node2);
          } else if (decorators) {
            throw this.raise(Errors.UnsupportedDecoratorExport, node);
          }
          this.checkDuplicateExports(node, "default");
          if (this.hasPlugin("exportDefaultFrom")) {
            if (decl.type === "Identifier" && decl.name === "from" && decl.end - decl.start === 4 && !decl.extra?.parenthesized) {
              this.raise(Errors.ExportDefaultFromAsIdentifier, decl);
            }
          }
          this.sawUnambiguousESM = true;
          return this.finishNode(node2, "ExportDefaultDeclaration");
        }
        throw this.unexpected(null, 2);
      }
      eatExportStar(_) {
        return this.eat(51);
      }
      maybeParseExportDefaultSpecifier(node, maybeDefaultIdentifier) {
        if (maybeDefaultIdentifier || this.isExportDefaultSpecifier()) {
          this.expectPlugin("exportDefaultFrom", maybeDefaultIdentifier?.start);
          const id = maybeDefaultIdentifier || this.parseIdentifier(true);
          const specifier = this.startNodeAtNode(id);
          specifier.exported = id;
          node.specifiers = [this.finishNode(specifier, "ExportDefaultSpecifier")];
          return true;
        }
        return false;
      }
      maybeParseExportNamespaceSpecifier(node) {
        if (this.isContextual(90)) {
          node.specifiers ??= [];
          const specifier = this.startNodeAt(this.state.lastTokStartLoc);
          this.next();
          specifier.exported = this.parseModuleExportName();
          node.specifiers.push(this.finishNode(specifier, "ExportNamespaceSpecifier"));
          return true;
        }
        return false;
      }
      maybeParseExportNamedSpecifiers(node) {
        if (this.match(2)) {
          const node2 = node;
          if (!node2.specifiers) node2.specifiers = [];
          const isTypeExport = node2.exportKind === "type";
          const startLoc = this.state.startLoc;
          this.setLoc(startLoc);
          const specifiers = this.parseExportSpecifiers(isTypeExport);
          if (this.isContextual(90) && !this.hasPrecedingLineBreak()) {
            this.expectPlugin("namespaceImportFilter");
            const specifier = this.startNodeAt(startLoc);
            specifier.exportsFilter = this.toNamespaceExportsFilter(specifiers);
            this.next();
            specifier.exported = this.parseModuleExportName();
            node2.specifiers.push(this.finishNode(specifier, "ExportNamespaceSpecifier"));
          } else {
            node2.specifiers.push(...specifiers);
          }
          node2.source = null;
          node2.attributes = [];
          node2.declaration = null;
          return true;
        }
        return false;
      }
      maybeParseExportDeclaration(node) {
        if (this.shouldParseExportDeclaration()) {
          node.specifiers = [];
          node.source = null;
          node.attributes = [];
          node.declaration = this.parseExportDeclaration(node);
          return true;
        }
        return false;
      }
      isAsyncFunction() {
        if (!this.isContextual(92)) return false;
        const next = this.nextTokenInLineStart();
        return this.isUnparsedContextual(next, "function");
      }
      parseExportDefaultExpression() {
        const expr = this.startNode();
        if (this.match(64)) {
          this.next();
          return this.parseFunction(expr, 1 | 4);
        } else if (this.isAsyncFunction()) {
          this.next();
          this.next();
          return this.parseFunction(expr, 1 | 4 | 8);
        }
        if (this.match(76)) {
          return this.parseClass(expr, true, true);
        }
        if (this.isContextual(104)) {
          const next = this.nextTokenInLineStart();
          const nextCh = this.codePointAtPos(next);
          if (nextCh === 123 || this.chStartsBindingIdentifier(nextCh, next)) {
            this.expectPlugin("structs");
            return this.parseStructDeclaration(expr, true);
          }
        }
        if (this.match(22)) {
          return this.parseClass(this.maybeTakeDecorators(this.parseDecorators(false), this.startNode()), true, true);
        }
        if (this.match(71) || this.match(70) || this.isLet() && !this.isReservedWordOnNewLineAfterLet(this.nextTokenStart()) || this.isUsing() || this.isAwaitUsing()) {
          throw this.raise(Errors.UnsupportedDefaultExport, this.state.startLoc);
        }
        const res = this.parseMaybeAssignAllowIn();
        this.semicolon();
        return res;
      }
      parseExportDeclaration(node) {
        if (this.match(76)) {
          const node2 = this.parseClass(this.startNode(), true, false);
          return node2;
        }
        if (this.isContextual(104) && this.nextTokenIsIdentifierOnSameLine()) {
          this.expectPlugin("structs");
          const node2 = this.parseStructDeclaration(this.startNode(), false);
          return node2;
        }
        if (this.isContextual(97)) {
          return this.parseVarStatement(this.startNode(), "let");
        }
        return this.parseStatementListItem();
      }
      isExportDefaultSpecifier() {
        const {
          type
        } = this.state;
        if (tokenIsIdentifier(type)) {
          if (type === 92 && !this.state.containsEsc || type === 97) {
            return false;
          }
          if ((type === 129 || type === 128 || type === 104) && !this.state.containsEsc) {
            const next2 = this.nextTokenStart();
            const nextChar = this.input.charCodeAt(next2);
            if (nextChar === 123 || this.chStartsBindingIdentifier(nextChar, next2) && !this.isUnparsedContextual(next2, "from")) {
              if (type !== 104) {
                this.expectOnePlugin(["flow", "typescript"]);
              }
              return false;
            }
          }
        } else if (!this.match(61)) {
          return false;
        }
        const next = this.nextTokenStart();
        const hasFrom = this.isUnparsedContextual(next, "from");
        if (this.input.charCodeAt(next) === 44 || tokenIsIdentifier(this.state.type) && hasFrom) {
          return true;
        }
        if (this.match(61) && hasFrom) {
          const nextAfterFrom = this.input.charCodeAt(this.hasPlugin("exportDefaultFrom") ? this.nextTokenStartSince(next + 4) : this.nextTokenInLineStartSince(next + 4));
          return nextAfterFrom === 34 || nextAfterFrom === 39;
        }
        return false;
      }
      parseExportFrom(node, expect) {
        if (this.eatContextual(95)) {
          node.source = this.parseImportSource();
          this.maybeParseImportAttributes(node);
        } else if (expect) {
          this.unexpected(null, 95);
        }
        this.semicolon();
      }
      shouldParseExportDeclaration() {
        const {
          type
        } = this.state;
        if (type === 22) {
          this.expectOnePlugin(["decorators", "decorators-legacy"]);
          if (this.hasPlugin("decorators")) {
            return true;
          }
        }
        if (this.isUsing()) {
          this.raise(Errors.UsingDeclarationExport, this.state.startLoc);
          return true;
        }
        if (this.isAwaitUsing()) {
          this.raise(Errors.UsingDeclarationExport, this.state.startLoc);
          return true;
        }
        return type === 70 || type === 71 || type === 64 || type === 76 || this.isLet() || this.isAsyncFunction() || this.isContextual(104) && this.nextTokenIsIdentifierOnSameLine();
      }
      checkNamedExport(node, isFrom) {
        if (node.specifiers?.length) {
          for (const specifier of node.specifiers) {
            const {
              exported
            } = specifier;
            const exportName = exported.type === "Identifier" ? exported.name : exported.value;
            this.checkDuplicateExports(specifier, exportName);
            if (!isFrom && specifier.type === "ExportSpecifier") {
              const {
                local
              } = specifier;
              if (local.type !== "Identifier") {
                this.raise(Errors.ExportBindingIsString, specifier, {
                  localName: local.value,
                  exportName,
                  typeModifierIn: node.exportKind === "type" ? "declaration" : specifier.exportKind === "type" ? "specifier" : void 0
                });
              } else {
                this.checkReservedWord(local.name, local.start, true, false);
                this.scope.checkLocalExport(local);
              }
            }
          }
        } else if (node.declaration) {
          const decl = node.declaration;
          if (decl.type === "FunctionDeclaration" || decl.type === "ClassDeclaration" || decl.type === "StructDeclaration") {
            const {
              id
            } = decl;
            if (!id) throw new Error("Assertion failure");
            this.checkDuplicateExports(node, id.name);
          } else if (decl.type === "VariableDeclaration") {
            for (const declaration of decl.declarations) {
              this.checkDeclaration(declaration.id);
            }
          }
        }
      }
      checkDeclaration(node) {
        if (node.type === "Identifier") {
          this.checkDuplicateExports(node, node.name);
        } else if (node.type === "ObjectPattern") {
          for (const prop of node.properties) {
            this.checkDeclaration(prop);
          }
        } else if (node.type === "ArrayPattern") {
          for (const elem of node.elements) {
            if (elem) {
              this.checkDeclaration(elem);
            }
          }
        } else if (node.type === "ObjectProperty") {
          this.checkDeclaration(node.value);
        } else if (node.type === "RestElement") {
          this.checkDeclaration(node.argument);
        } else if (node.type === "AssignmentPattern") {
          this.checkDeclaration(node.left);
        }
      }
      checkDuplicateExports(node, exportName) {
        if (this.exportedIdentifiers.has(exportName)) {
          if (exportName === "default") {
            this.raise(Errors.DuplicateDefaultExport, node);
          } else {
            this.raise(Errors.DuplicateExport, node, {
              exportName
            });
          }
        }
        this.exportedIdentifiers.add(exportName);
      }
      parseExportSpecifiers(isInTypeExport) {
        const nodes = [];
        let first = true;
        this.expect(2);
        while (!this.eat(4)) {
          if (first) {
            first = false;
          } else {
            this.expect(8);
            if (this.eat(4)) break;
          }
          const isMaybeTypeOnly = this.isContextual(129);
          const isString = this.match(133);
          const node = this.startNode();
          node.local = this.parseModuleExportName();
          nodes.push(this.parseExportSpecifier(node, isString, isInTypeExport, isMaybeTypeOnly));
        }
        return nodes;
      }
      parseExportSpecifier(node, isString, isInTypeExport, isMaybeTypeOnly) {
        if (this.eatContextual(90)) {
          node.exported = this.parseModuleExportName();
        } else if (isString) {
          node.exported = this.cloneStringLiteral(node.local);
        } else if (!node.exported) {
          node.exported = this.cloneIdentifier(node.local);
        }
        return this.finishNode(node, "ExportSpecifier");
      }
      parseModuleExportName() {
        if (this.match(133)) {
          const result = this.parseStringLiteral(this.state.value);
          const surrogate = loneSurrogate.exec(result.value);
          if (surrogate) {
            this.raise(Errors.ModuleExportNameHasLoneSurrogate, result, {
              surrogateCharCode: surrogate[0].charCodeAt(0)
            });
          }
          return result;
        }
        return this.parseIdentifier(true);
      }
      toNamespaceExportsFilter(specifiers) {
        const seen = /* @__PURE__ */ new Set();
        return specifiers.map((specifier) => {
          let name, alias, kind;
          if (specifier.type === "ImportSpecifier") {
            ({
              imported: name,
              local: alias,
              importKind: kind
            } = specifier);
          } else {
            ({
              local: name,
              exported: alias,
              exportKind: kind
            } = specifier);
          }
          const nameString = name.type === "Identifier" ? name.name : this.isStringModuleExportName(name) ? name.value : null;
          if (nameString !== null) {
            if (seen.has(nameString)) {
              this.raise(Errors.FilteredNamespaceDuplicateName, name, {
                name: nameString
              });
            }
            seen.add(nameString);
          }
          let invalid = false;
          if (alias.start !== name.start) {
            this.raise(Errors.FilteredNamespaceRename, alias);
            invalid = true;
          }
          if (kind === "type" || kind === "typeof") {
            this.raise(Errors.FilteredNamespaceTypeModifier, specifier);
            invalid = true;
          }
          if (invalid) {
            return specifier;
          }
          this.replaceNodeInPendingComments(specifier, name);
          return name;
        });
      }
      checkImportPhase(node) {
        if (node.phase == null) {
          return;
        }
        const {
          specifiers
        } = node;
        const singleBindingType = specifiers.length === 1 ? specifiers[0].type : null;
        if (node.phase === "source") {
          if (singleBindingType !== "ImportDefaultSpecifier") {
            this.raise(Errors.SourcePhaseImportRequiresDefault, node);
          }
        } else if (node.phase === "defer") {
          if (singleBindingType !== "ImportNamespaceSpecifier") {
            this.raise(Errors.DeferImportRequiresNamespace, node);
          }
        }
      }
      isPotentialImportPhase(isExport) {
        if (isExport) {
          if (!this.isContextual(94)) return false;
          const ch = this.lookaheadCharCode();
          return ch === 123 || ch === 42;
        }
        return this.isContextual(102) || this.isContextual(94);
      }
      applyImportPhase(node, isExport, phase, loc) {
        if (isExport) {
          if (phase === "defer") {
            this.expectPlugin("deferredReexports", loc);
            node.phase = "defer";
          }
          return;
        }
        if (phase === "source") {
          this.expectPlugin("sourcePhaseImports", loc);
          node.phase = "source";
        } else if (phase === "defer") {
          this.expectPlugin("deferredImportEvaluation", loc);
          node.phase = "defer";
        } else if (this.hasPlugin("sourcePhaseImports") || this.hasPlugin("deferredImportEvaluation")) {
          node.phase = null;
        }
      }
      parseMaybeImportPhase(node, isExport) {
        if (!this.isPotentialImportPhase(isExport)) {
          this.applyImportPhase(node, isExport, null);
          return null;
        }
        const phaseIdentifier = this.startNode();
        const phaseIdentifierName = this.parseIdentifierName(true);
        const {
          type
        } = this.state;
        const isImportPhase = tokenIsKeywordOrIdentifier(type) ? type !== 95 || this.lookaheadCharCode() === 102 : type !== 8;
        if (isImportPhase) {
          this.applyImportPhase(node, isExport, phaseIdentifierName, phaseIdentifier.start);
          return null;
        } else {
          this.applyImportPhase(node, isExport, null);
          return this.createIdentifier(phaseIdentifier, phaseIdentifierName);
        }
      }
      isPrecedingIdImportPhase(phase) {
        const {
          type
        } = this.state;
        return tokenIsIdentifier(type) ? type !== 95 || this.lookaheadCharCode() === 102 : type !== 8;
      }
      parseImport(node) {
        if (this.match(133)) {
          return this.parseImportSourceAndAttributes(node);
        }
        return this.parseImportSpecifiersAndAfter(node, this.parseMaybeImportPhase(node, false));
      }
      parseImportSpecifiersAndAfter(node, maybeDefaultIdentifier) {
        node.specifiers = [];
        const hasDefault = this.maybeParseDefaultImportSpecifier(node, maybeDefaultIdentifier);
        const parseNext = !hasDefault || this.eat(8);
        const hasStar = parseNext && this.maybeParseStarImportSpecifier(node);
        if (parseNext && !hasStar) this.parseNamedOrFilteredImportSpecifiers(node);
        this.expectContextual(95);
        return this.parseImportSourceAndAttributes(node);
      }
      parseImportSourceAndAttributes(node) {
        node.specifiers ??= [];
        node.source = this.parseImportSource();
        this.maybeParseImportAttributes(node);
        this.checkImportPhase(node);
        this.semicolon();
        this.sawUnambiguousESM = true;
        return this.finishNode(node, "ImportDeclaration");
      }
      parseImportSource() {
        if (!this.match(133)) this.unexpected();
        return this.parseExprAtom();
      }
      parseImportSpecifierLocal(node, specifier, type) {
        specifier.local = this.parseIdentifier();
        node.specifiers.push(this.finishImportSpecifier(specifier, type));
      }
      finishImportSpecifier(specifier, type) {
        this.checkLVal(specifier.local, {
          type
        }, 8201);
        return this.finishNode(specifier, type);
      }
      parseImportAttributes() {
        this.expect(2);
        const attrs = [];
        const attrNames = /* @__PURE__ */ new Set();
        do {
          if (this.match(4)) {
            break;
          }
          const node = this.startNode();
          const keyName = this.state.value;
          if (attrNames.has(keyName)) {
            this.raise(Errors.ModuleAttributesWithDuplicateKeys, this.state.startLoc, {
              key: keyName
            });
          }
          attrNames.add(keyName);
          if (this.match(133)) {
            node.key = this.parseStringLiteral(keyName);
          } else {
            node.key = this.parseIdentifier(true);
          }
          this.expect(10);
          if (!this.match(133)) {
            throw this.raise(Errors.ModuleAttributeInvalidValue, this.state.startLoc);
          }
          node.value = this.parseStringLiteral(this.state.value);
          attrs.push(this.finishNode(node, "ImportAttribute"));
        } while (this.eat(8));
        this.expect(4);
        return attrs;
      }
      maybeParseImportAttributes(node) {
        let attributes;
        if (this.match(72)) {
          if (this.hasPrecedingLineBreak() && this.lookaheadCharCode() === 40) {
            return;
          }
          this.next();
          attributes = this.parseImportAttributes();
        } else {
          attributes = [];
        }
        node.attributes = attributes;
      }
      maybeParseDefaultImportSpecifier(node, maybeDefaultIdentifier) {
        if (maybeDefaultIdentifier) {
          const specifier = this.startNodeAtNode(maybeDefaultIdentifier);
          specifier.local = maybeDefaultIdentifier;
          node.specifiers.push(this.finishImportSpecifier(specifier, "ImportDefaultSpecifier"));
          return true;
        } else if (tokenIsKeywordOrIdentifier(this.state.type)) {
          this.parseImportSpecifierLocal(node, this.startNode(), "ImportDefaultSpecifier");
          return true;
        }
        return false;
      }
      maybeParseStarImportSpecifier(node) {
        if (this.match(51)) {
          const specifier = this.startNode();
          this.next();
          this.expectContextual(90);
          this.parseImportSpecifierLocal(node, specifier, "ImportNamespaceSpecifier");
          return true;
        }
        return false;
      }
      parseNamedOrFilteredImportSpecifiers(node) {
        const startLoc = this.state.startLoc;
        this.setLoc(startLoc);
        const specifiersStart = node.specifiers.length;
        this.parseNamedImportSpecifiers(node);
        if (this.isContextual(90)) {
          this.expectPlugin("namespaceImportFilter");
          const specifier = this.startNodeAt(startLoc);
          specifier.exportsFilter = this.toNamespaceExportsFilter(node.specifiers.splice(specifiersStart));
          this.next();
          this.parseImportSpecifierLocal(node, specifier, "ImportNamespaceSpecifier");
          return;
        }
        const isInTypeOnlyImport = node.importKind === "type" || node.importKind === "typeof";
        for (let i = specifiersStart; i < node.specifiers.length; i++) {
          this.checkImportSpecifier(node.specifiers[i], isInTypeOnlyImport);
        }
      }
      parseNamedImportSpecifiers(node) {
        let first = true;
        this.expect(2);
        while (!this.eat(4)) {
          if (first) {
            first = false;
          } else {
            if (this.eat(10)) {
              throw this.raise(Errors.DestructureNamedImport, this.state.startLoc);
            }
            this.expect(8);
            if (this.eat(4)) break;
          }
          const specifier = this.startNode();
          const importedIsString = this.match(133);
          const isMaybeTypeOnly = this.isContextual(129);
          specifier.imported = this.parseModuleExportName();
          const importSpecifier = this.parseImportSpecifier(specifier, importedIsString, node.importKind === "type" || node.importKind === "typeof", isMaybeTypeOnly);
          node.specifiers.push(importSpecifier);
        }
      }
      parseImportSpecifier(specifier, importedIsString, isInTypeOnlyImport, isMaybeTypeOnly) {
        if (this.eatContextual(90)) {
          specifier.local = this.parseIdentifier();
        } else {
          specifier.local ??= this.cloneIdentifier(specifier.imported);
        }
        return this.finishNode(specifier, "ImportSpecifier");
      }
      checkImportSpecifier(specifier, isInTypeOnlyImport, bindingType = 8201, checkReservedWord = true) {
        const {
          imported,
          local
        } = specifier;
        if (this.isStringModuleExportName(local)) {
          throw this.raise(Errors.ImportBindingIsString, specifier, {
            importName: imported.value
          });
        }
        if (checkReservedWord && local.start === imported.start) {
          this.checkReservedWord(local.name, local.start, true, true);
        }
        this.checkLVal(local, {
          type: "ImportSpecifier"
        }, bindingType);
      }
      isStringModuleExportName(node) {
        return node.type === "StringLiteral" || node.type === "Literal";
      }
      isThisParam(param) {
        return param.type === "Identifier" && param.name === "this";
      }
    };
    keywordAndTSRelationalOperator = /in(?:stanceof)?|as|satisfies/y;
    TSErrorTemplates = {
      AbstractMethodHasImplementation: ({
        methodName
      }) => `Method '${methodName}' cannot have an implementation because it is marked abstract.`,
      AbstractPropertyHasInitializer: ({
        propertyName
      }) => `Property '${propertyName}' cannot have an initializer because it is marked abstract.`,
      AccessorCannotBeOptional: "An 'accessor' property cannot be declared optional.",
      AccessorCannotDeclareThisParameter: "'get' and 'set' accessors cannot declare 'this' parameters.",
      AccessorCannotHaveTypeParameters: "An accessor cannot have type parameters.",
      ClassMethodHasDeclare: "Class methods cannot have the 'declare' modifier.",
      ClassMethodHasReadonly: "Class methods cannot have the 'readonly' modifier.",
      ConstInitializerMustBeStringOrNumericLiteralOrLiteralEnumReference: "A 'const' initializer in an ambient context must be a string or numeric literal or literal enum reference.",
      ConstructorHasTypeParameters: "Type parameters cannot appear on a constructor declaration.",
      DeclaratorDefiniteAssertionRequiresTypeAnnotation: "Declarations with definite assignment assertions must also have type annotations.",
      DeclaratorDefiniteAssertionWithInitializer: "Declarations with initializers cannot also have definite assignment assertions.",
      DeclareAccessor: ({
        kind
      }) => `'declare' is not allowed in ${kind}ters.`,
      DeclareClassFieldHasInitializer: "Initializers are not allowed in ambient contexts.",
      DeclareFunctionHasImplementation: "An implementation cannot be declared in ambient contexts.",
      DecoratorAbstractMethod: ({
        kind
      }) => `Decorators can't be used with ${kind.startsWith("a") ? "an" : "a"} ${kind}.`,
      DuplicateAccessibilityModifier: ({
        modifier
      }) => `Accessibility modifier already seen: '${modifier}'.`,
      DuplicateModifier: ({
        modifier
      }) => `Duplicate modifier: '${modifier}'.`,
      EmptyHeritageClauseType: ({
        token
      }) => `'${token}' list cannot be empty.`,
      EmptyNamespaceName: "Namespace must be given a name.",
      EmptyTypeArguments: "Type argument list cannot be empty.",
      EmptyTypeParameters: "Type parameter list cannot be empty.",
      ExpectedAmbientAfterExportDeclare: "'export declare' must be followed by an ambient declaration.",
      ExportAssignmentInTSNamespace: "An export assignment cannot be used in a namespace.",
      ExportInTSNamespace: "Export declarations are not permitted in a namespace.",
      ImportAliasHasImportType: "An import alias can not use 'import type'.",
      ImportInTSNamespace: "Import declarations in a namespace cannot reference a module.",
      IncompatibleModifiers: ({
        modifiers
      }) => `'${modifiers[0]}' modifier cannot be used with '${modifiers[1]}' modifier.`,
      IndexSignatureHasAbstract: "Index signatures cannot have the 'abstract' modifier.",
      IndexSignatureHasAccessibility: ({
        modifier
      }) => `Index signatures cannot have an accessibility modifier ('${modifier}').`,
      IndexSignatureHasDeclare: "Index signatures cannot have the 'declare' modifier.",
      IndexSignatureHasOverride: "'override' modifier cannot appear on an index signature.",
      IndexSignatureHasStatic: "Index signatures cannot have the 'static' modifier.",
      InitializerNotAllowedInAmbientContext: "Initializers are not allowed in ambient contexts.",
      InlineModuleDeclarationMustUseString: "`module ... {}` declarations must have a string name. Use `namespace ... {}` instead.",
      InvalidHeritageClauseType: ({
        token
      }) => `'${token}' list can only include identifiers or qualified-names with optional type arguments.`,
      InvalidModifierOnAwaitUsingDeclaration: (modifier) => `'${modifier}' modifier cannot appear on an await using declaration.`,
      InvalidModifierOnTypeMember: ({
        modifier
      }) => `'${modifier}' modifier cannot appear on a type member.`,
      InvalidModifierOnTypeParameter: ({
        modifier
      }) => `'${modifier}' modifier cannot appear on a type parameter.`,
      InvalidModifierOnTypeParameterPositions: ({
        modifier
      }) => `'${modifier}' modifier can only appear on a type parameter of a class, interface or type alias.`,
      InvalidModifierOnUsingDeclaration: (modifier) => `'${modifier}' modifier cannot appear on a using declaration.`,
      InvalidModifiersOrder: ({
        orderedModifiers
      }) => `'${orderedModifiers[0]}' modifier must precede '${orderedModifiers[1]}' modifier.`,
      InvalidNamespaceName: (value) => `Namespace name cannot be '${value}'.`,
      InvalidPropertyAccessAfterInstantiationExpression: "Invalid property access after an instantiation expression. You can either wrap the instantiation expression in parentheses, or delete the type arguments.",
      InvalidTupleMemberLabel: "Tuple members must be labeled with a simple identifier.",
      MissingInterfaceName: "'interface' declarations must be followed by an identifier.",
      NamespaceExportInTSNamespace: "Global module exports may only appear at top level.",
      NonAbstractClassHasAbstractMethod: "Abstract methods can only appear within an abstract class.",
      NonClassMethodPropertyHasAbstractModifier: "'abstract' modifier can only appear on a class, method, or property declaration.",
      OptionalTypeBeforeRequired: "A required element cannot follow an optional element.",
      OverrideNotInSubClass: "This member cannot have an 'override' modifier because its containing class does not extend another class.",
      PatternIsOptional: "A binding pattern parameter cannot be optional in an implementation signature.",
      PrivateElementHasAbstract: "Private elements cannot have the 'abstract' modifier.",
      PrivateElementHasAccessibility: ({
        modifier
      }) => `Private elements cannot have an accessibility modifier ('${modifier}').`,
      ReadonlyForMethodSignature: "'readonly' modifier can only appear on a property declaration or index signature.",
      ReservedArrowTypeParam: "This syntax is reserved in files with the .mts or .cts extension. Add a trailing comma, as in `<T,>() => ...`.",
      ReservedTypeAssertion: "This syntax is reserved in files with the .mts or .cts extension. Use an `as` expression instead.",
      SetAccessorCannotHaveOptionalParameter: "A 'set' accessor cannot have an optional parameter.",
      SetAccessorCannotHaveRestParameter: "A 'set' accessor cannot have rest parameter.",
      SetAccessorCannotHaveReturnType: "A 'set' accessor cannot have a return type annotation.",
      SingleTypeParameterWithoutTrailingComma: ({
        typeParameterName
      }) => `Single type parameter ${typeParameterName} should have a trailing comma. Example usage: <${typeParameterName},>.`,
      StaticBlockCannotHaveModifier: "Static class blocks cannot have any modifier.",
      TupleOptionalAfterType: "A labeled tuple optional element must be declared using a question mark after the name and before the colon (`name?: type`), rather than after the type (`name: type?`).",
      TypeAnnotationAfterAssign: "Type annotations must come before default assignments, e.g. instead of `age = 25: number` use `age: number = 25`.",
      TypeImportCannotSpecifyDefaultAndNamed: "A type-only import can specify a default import or named bindings, but not both.",
      TypeModifierIsUsedInTypeExports: "The 'type' modifier cannot be used on a named export when 'export type' is used on its export statement.",
      TypeModifierIsUsedInTypeImports: "The 'type' modifier cannot be used on a named import when 'import type' is used on its import statement.",
      UnexpectedParameterInitializer: "A parameter initializer is only allowed in a function or constructor implementation.",
      UnexpectedParameterModifier: "A parameter property is only allowed in a constructor implementation.",
      UnexpectedReadonly: "'readonly' type modifier is only permitted on array and tuple literal types.",
      UnexpectedTypeAnnotation: "Did not expect a type annotation here.",
      UnexpectedTypeCastInParameter: "Unexpected type cast in parameter position.",
      UnexpectedTypeDeclaration: (type) => `'${type}' declarations can only be declared inside a block.`,
      UnsupportedImportTypeArgument: "Argument in a type import must be a string literal.",
      UnsupportedParameterPropertyKind: "A parameter property may not be declared using a binding pattern.",
      UnsupportedSignatureParameterKind: ({
        type
      }) => `Name in a signature must be an Identifier, ObjectPattern or ArrayPattern, instead got ${type}.`,
      UsingDeclarationInAmbientContext: (kind) => `'${kind}' declarations are not allowed in ambient contexts.`
    };
    TSErrors = ParseErrorEnum`typescript`(TSErrorTemplates);
    ClassMemberModifiers = buildModifiersMap(["declare", "private", "public", "protected", "override", "abstract", "readonly", "static"], ["in", "out"]);
    IndexSignatureModifiers = buildModifiersMap(["readonly"], ["declare", "abstract", "private", "protected", "public", "static", "override"]);
    BindingElementModifiers = buildModifiersMap(["public", "private", "protected", "override", "readonly"]);
    AccessModifiers = buildModifiersMap(["private", "public", "protected"]);
    typescript = (superClass) => class TypeScriptParserMixin extends superClass {
      getScopeHandler() {
        return TypeScriptScopeHandler;
      }
      tsIsIdentifier() {
        return tokenIsIdentifier(this.state.type);
      }
      tsTokenCanFollowModifier() {
        return this.match(0) || this.match(2) || this.match(51) || this.match(17) || this.match(137) || this.isLiteralPropertyName();
      }
      tsNextTokenOnSameLineAndCanFollowModifier() {
        this.next();
        if (this.hasPrecedingLineBreak()) {
          return false;
        }
        return this.tsTokenCanFollowModifier();
      }
      tsNextTokenCanFollowModifier() {
        if (this.match(103)) {
          this.next();
          return this.tsTokenCanFollowModifier();
        }
        return this.tsNextTokenOnSameLineAndCanFollowModifier();
      }
      tsParseModifier(modifiers, stopOnStartOfClassStaticBlock, hasSeenStaticModifier) {
        if (!tokenIsIdentifier(this.state.type) && this.state.type !== 54 && this.state.type !== 71) {
          return void 0;
        }
        const modifier = this.state.value;
        if (modifiers.has(modifier)) {
          if (hasSeenStaticModifier && this.match(103)) {
            return void 0;
          }
          if (stopOnStartOfClassStaticBlock && this.tsIsStartOfStaticBlocks()) {
            return void 0;
          }
          const escapedKeywordLoc = this.state.containsEsc && !tokenIsIdentifier(this.state.type) ? this.state.startLoc : null;
          if (escapedKeywordLoc) this.state.containsEsc = false;
          if (this.tsTryParse(this.tsNextTokenCanFollowModifier.bind(this))) {
            if (escapedKeywordLoc) {
              this.raise(Errors.InvalidEscapedReservedWord, escapedKeywordLoc, {
                reservedWord: modifier
              });
            }
            return modifier;
          }
          if (escapedKeywordLoc) this.state.containsEsc = true;
        }
        return void 0;
      }
      tsParseModifiers(modifiers, errorTemplate = TSErrors.InvalidModifierOnTypeMember, modified, stopOnStartOfClassStaticBlock = false) {
        const enforceOrder = (loc, modifier, before, after) => {
          if (modifier === before && modified[after]) {
            this.raise(TSErrors.InvalidModifiersOrder, loc, {
              orderedModifiers: [before, after]
            });
          }
        };
        const incompatible = (loc, modifier, mod1, mod2) => {
          if (modified[mod1] && modifier === mod2 || modified[mod2] && modifier === mod1) {
            this.raise(TSErrors.IncompatibleModifiers, loc, {
              modifiers: [mod1, mod2]
            });
          }
        };
        for (; ; ) {
          const {
            startLoc
          } = this.state;
          const modifier = this.tsParseModifier(modifiers, stopOnStartOfClassStaticBlock, modified.static);
          if (!modifier) break;
          if (tsIsAccessModifier(modifier)) {
            if (modified.accessibility) {
              this.raise(TSErrors.DuplicateAccessibilityModifier, startLoc, {
                modifier
              });
            } else {
              enforceOrder(startLoc, modifier, modifier, "override");
              enforceOrder(startLoc, modifier, modifier, "static");
              enforceOrder(startLoc, modifier, modifier, "readonly");
              modified.accessibility = modifier;
            }
          } else if (tsIsVarianceAnnotations(modifier)) {
            if (modified[modifier]) {
              this.raise(TSErrors.DuplicateModifier, startLoc, {
                modifier
              });
            }
            modified[modifier] = true;
            enforceOrder(startLoc, modifier, "in", "out");
          } else {
            if (Object.hasOwn(modified, modifier)) {
              this.raise(TSErrors.DuplicateModifier, startLoc, {
                modifier
              });
            } else {
              enforceOrder(startLoc, modifier, "static", "readonly");
              enforceOrder(startLoc, modifier, "static", "override");
              enforceOrder(startLoc, modifier, "override", "readonly");
              enforceOrder(startLoc, modifier, "abstract", "override");
              incompatible(startLoc, modifier, "declare", "override");
              incompatible(startLoc, modifier, "static", "abstract");
            }
            modified[modifier] = true;
          }
          if (!modifiers.get(modifier)) {
            this.raise(errorTemplate, startLoc, {
              modifier
            });
          }
        }
      }
      tsIsListTerminator(kind) {
        switch (kind) {
          case "EnumMembers":
          case "TypeMembers":
            return this.match(4);
          case "HeritageClauseElement":
            return this.match(2);
          case "TupleElementTypes":
            return this.match(1);
          case "TypeParametersOrArguments":
            return this.match(44);
        }
      }
      tsParseList(kind, parseElement) {
        const result = [];
        while (!this.tsIsListTerminator(kind)) {
          result.push(parseElement());
        }
        return result;
      }
      tsParseDelimitedList(kind, parseElement, refTrailingCommaPos) {
        return nonNull(this.tsParseDelimitedListWorker(kind, parseElement, true, refTrailingCommaPos));
      }
      tsParseDelimitedListWorker(kind, parseElement, expectSuccess, refTrailingCommaPos) {
        const result = [];
        let trailingCommaPos = -1;
        for (; ; ) {
          if (this.tsIsListTerminator(kind)) {
            break;
          }
          trailingCommaPos = -1;
          const element = parseElement();
          if (element == null) {
            return void 0;
          }
          result.push(element);
          if (this.eat(8)) {
            trailingCommaPos = this.state.lastTokStartLoc.index;
            continue;
          }
          if (this.tsIsListTerminator(kind)) {
            break;
          }
          if (expectSuccess) {
            this.expect(8);
          }
          return void 0;
        }
        if (refTrailingCommaPos) {
          refTrailingCommaPos.value = trailingCommaPos;
        }
        return result;
      }
      tsParseBracketedList(kind, parseElement, bracket, skipFirstToken, refTrailingCommaPos) {
        if (!skipFirstToken) {
          if (bracket) {
            this.expect(0);
          } else {
            this.expect(43);
          }
        }
        const result = this.tsParseDelimitedList(kind, parseElement, refTrailingCommaPos);
        if (bracket) {
          this.expect(1);
        } else {
          this.expect(44);
        }
        return result;
      }
      tsParseImportType() {
        const node = this.startNode();
        this.expect(79);
        this.expect(6);
        if (!this.match(133)) {
          this.raise(TSErrors.UnsupportedImportTypeArgument, this.state.startLoc);
          node.source = this.tsParseNonConditionalType();
        } else {
          node.source = this.parseStringLiteral(this.state.value);
        }
        if (this.eat(8)) {
          node.options = this.tsParseImportTypeOptions();
        } else {
          node.options = null;
        }
        this.expect(7);
        if (this.eat(12)) {
          node.qualifier = this.tsParseEntityName(1 | 2);
        }
        if (this.match(43)) {
          node.typeArguments = this.tsParseTypeArguments();
        }
        return this.finishNode(node, "TSImportType");
      }
      tsParseImportTypeOptions() {
        const node = this.startNode();
        this.expect(2);
        const withProperty = this.startNode();
        if (this.isContextual(72)) {
          withProperty.method = false;
          withProperty.key = this.parseIdentifier(true);
          withProperty.computed = false;
          withProperty.shorthand = false;
        } else {
          this.unexpected(null, 72);
        }
        this.expect(10);
        withProperty.value = this.tsParseImportTypeWithPropertyValue();
        node.properties = [this.finishObjectProperty(withProperty)];
        this.eat(8);
        this.expect(4);
        return this.finishNode(node, "ObjectExpression");
      }
      tsParseImportTypeWithPropertyValue() {
        const node = this.startNode();
        const properties = [];
        this.expect(2);
        while (!this.match(4)) {
          const type = this.state.type;
          if (tokenIsIdentifier(type) || type === 133) {
            properties.push(super.parsePropertyDefinition(null));
          } else {
            this.unexpected();
          }
          this.eat(8);
        }
        node.properties = properties;
        this.next();
        return this.finishNode(node, "ObjectExpression");
      }
      tsParseEntityName(flags) {
        let entity;
        if (flags & 1 && this.match(74)) {
          if (flags & 2) {
            entity = this.parseIdentifier(true);
          } else {
            const node = this.startNode();
            this.next();
            entity = this.finishNode(node, "ThisExpression");
          }
        } else {
          entity = this.parseIdentifier(!!(flags & 1));
        }
        while (this.eat(12)) {
          const node = this.startNodeAtNode(entity);
          node.left = entity;
          node.right = this.parseIdentifier(!!(flags & 1));
          entity = this.finishNode(node, "TSQualifiedName");
        }
        return entity;
      }
      tsParseTypeReference() {
        const node = this.startNode();
        node.typeName = this.tsParseEntityName(1);
        if (!this.hasPrecedingLineBreak() && this.match(43)) {
          node.typeArguments = this.tsParseTypeArguments();
        }
        return this.finishNode(node, "TSTypeReference");
      }
      tsParseThisTypePredicate(lhs) {
        this.next();
        const node = this.startNodeAtNode(lhs);
        node.parameterName = lhs;
        node.typeAnnotation = this.tsParseTypeAnnotation(false);
        node.asserts = false;
        return this.finishNode(node, "TSTypePredicate");
      }
      tsParseThisTypeNode() {
        const node = this.startNode();
        this.next();
        return this.finishNode(node, "TSThisType");
      }
      tsParseTypeQuery() {
        const node = this.startNode();
        this.expect(83);
        if (this.match(79)) {
          node.exprName = this.tsParseImportType();
        } else {
          node.exprName = this.tsParseEntityName(1);
        }
        if (!this.hasPrecedingLineBreak() && this.match(43)) {
          node.typeArguments = this.tsParseTypeArguments();
        }
        return this.finishNode(node, "TSTypeQuery");
      }
      tsParseInOutModifiers = this.tsParseModifiers.bind(this, buildModifiersMap(["in", "out"], ["const", "public", "private", "protected", "readonly", "declare", "abstract", "override"]), TSErrors.InvalidModifierOnTypeParameter);
      tsParseConstModifier = this.tsParseModifiers.bind(this, buildModifiersMap(["const"], ["in", "out"]), TSErrors.InvalidModifierOnTypeParameterPositions);
      tsParseInOutConstModifiers = this.tsParseModifiers.bind(this, buildModifiersMap(["in", "out", "const"], ["public", "private", "protected", "readonly", "declare", "abstract", "override"]), TSErrors.InvalidModifierOnTypeParameter);
      tsParseTypeParameter(parseModifiers) {
        const node = this.startNode();
        parseModifiers(node);
        node.name = this.tsParseTypeParameterName();
        node.constraint = this.tsEatThenParseType(77);
        node.default = this.tsEatThenParseType(25);
        return this.finishNode(node, "TSTypeParameter");
      }
      tsTryParseTypeParameters(parseModifiers) {
        if (this.match(43)) {
          return this.tsParseTypeParameters(parseModifiers);
        }
      }
      tsParseTypeParameters(parseModifiers) {
        const node = this.startNode();
        if (this.match(43) || this.match(141)) {
          this.next();
        } else {
          this.unexpected();
        }
        const refTrailingCommaPos = {
          value: -1
        };
        node.params = this.tsParseBracketedList("TypeParametersOrArguments", this.tsParseTypeParameter.bind(this, parseModifiers), false, true, refTrailingCommaPos);
        if (node.params.length === 0) {
          this.raise(TSErrors.EmptyTypeParameters, node);
        }
        if (refTrailingCommaPos.value !== -1) {
          this.addExtra(node, "trailingComma", refTrailingCommaPos.value);
        }
        return this.finishNode(node, "TSTypeParameterDeclaration");
      }
      tsFillSignature(returnToken, signature) {
        const returnTokenRequired = returnToken === 15;
        const paramsKey = "params";
        const returnTypeKey = "returnType";
        signature.typeParameters = this.tsTryParseTypeParameters(this.tsParseConstModifier);
        this.expect(6);
        signature[paramsKey] = this.tsParseBindingListForSignature();
        if (returnTokenRequired) {
          signature[returnTypeKey] = this.tsParseTypeOrTypePredicateAnnotation(returnToken);
        } else if (this.match(returnToken)) {
          signature[returnTypeKey] = this.tsParseTypeOrTypePredicateAnnotation(returnToken);
        }
      }
      tsParseBindingListForSignature() {
        const list = super.parseBindingList(7, 41, 2);
        for (const pattern of list) {
          const {
            type
          } = pattern;
          if (type === "AssignmentPattern" || type === "TSParameterProperty") {
            this.raise(TSErrors.UnsupportedSignatureParameterKind, pattern, {
              type
            });
          }
        }
        return list;
      }
      tsParseTypeMemberSemicolon() {
        if (!this.eat(8) && !this.isLineTerminator()) {
          this.expect(9);
        }
      }
      tsParseSignatureMember(kind, node) {
        this.tsFillSignature(10, node);
        this.tsParseTypeMemberSemicolon();
        return this.finishNode(node, kind);
      }
      tsIsUnambiguouslyIndexSignature() {
        this.next();
        if (tokenIsIdentifier(this.state.type)) {
          this.next();
          return this.match(10);
        }
        return false;
      }
      tsTryParseIndexSignature(node) {
        if (!(this.match(0) && this.tsLookAhead(this.tsIsUnambiguouslyIndexSignature.bind(this)))) {
          return;
        }
        this.expect(0);
        const id = this.parseIdentifier();
        id.typeAnnotation = this.tsParseTypeAnnotation();
        this.resetEndLocation(id);
        this.expect(1);
        node.parameters = [id];
        const type = this.tsTryParseTypeAnnotation();
        if (type) node.typeAnnotation = type;
        this.tsParseTypeMemberSemicolon();
        return this.finishNode(node, "TSIndexSignature");
      }
      tsParsePropertyOrMethodSignature(node, readonly) {
        if (this.eat(13)) node.optional = true;
        if (this.match(6) || this.match(43)) {
          if (readonly) {
            this.raise(TSErrors.ReadonlyForMethodSignature, node);
          }
          const method = node;
          if (method.kind && this.match(43)) {
            this.raise(TSErrors.AccessorCannotHaveTypeParameters, this.state.curPosition());
          }
          this.tsFillSignature(10, method);
          this.tsParseTypeMemberSemicolon();
          if (method.kind === "get") {
            if (method.params.length > 0) {
              this.raise(Errors.BadGetterArity, this.state.curPosition());
              if (this.isThisParam(method.params[0])) {
                this.raise(TSErrors.AccessorCannotDeclareThisParameter, this.state.curPosition());
              }
            }
          } else if (method.kind === "set") {
            if (method.params.length !== 1) {
              this.raise(Errors.BadSetterArity, this.state.curPosition());
            } else {
              const firstParameter = method.params[0];
              if (this.isThisParam(firstParameter)) {
                this.raise(TSErrors.AccessorCannotDeclareThisParameter, this.state.curPosition());
              }
              if (firstParameter.type === "Identifier" && firstParameter.optional) {
                this.raise(TSErrors.SetAccessorCannotHaveOptionalParameter, this.state.curPosition());
              }
              if (firstParameter.type === "RestElement") {
                this.raise(TSErrors.SetAccessorCannotHaveRestParameter, this.state.curPosition());
              }
            }
            if (method.returnType) {
              this.raise(TSErrors.SetAccessorCannotHaveReturnType, method.returnType);
            }
          } else {
            method.kind = "method";
          }
          return this.finishNode(method, "TSMethodSignature");
        } else {
          const property = node;
          if (readonly) property.readonly = true;
          const type = this.tsTryParseTypeAnnotation();
          if (type) property.typeAnnotation = type;
          this.tsParseTypeMemberSemicolon();
          return this.finishNode(property, "TSPropertySignature");
        }
      }
      tsParseTypeMember() {
        const node = this.startNode();
        if (this.match(6) || this.match(43)) {
          return this.tsParseSignatureMember("TSCallSignatureDeclaration", node);
        }
        if (this.match(73)) {
          const id = this.startNode();
          this.next();
          if (this.match(6) || this.match(43)) {
            return this.tsParseSignatureMember("TSConstructSignatureDeclaration", node);
          } else {
            node.key = this.createIdentifier(id, "new");
            return this.tsParsePropertyOrMethodSignature(node, false);
          }
        }
        this.tsParseModifiers(IndexSignatureModifiers, void 0, node);
        const idx = this.tsTryParseIndexSignature(node);
        if (idx) {
          return idx;
        }
        super.parsePropertyName(node);
        if (!node.computed && node.key.type === "Identifier" && (node.key.name === "get" || node.key.name === "set") && this.tsTokenCanFollowModifier()) {
          node.kind = node.key.name;
          super.parsePropertyName(node);
          if (!this.match(6) && !this.match(43)) {
            this.unexpected(null, 6);
          }
        }
        return this.tsParsePropertyOrMethodSignature(node, !!node.readonly);
      }
      tsParseTypeLiteral() {
        const node = this.startNode();
        node.members = this.tsParseObjectTypeMembers();
        return this.finishNode(node, "TSTypeLiteral");
      }
      tsParseObjectTypeMembers() {
        this.expect(2);
        const members = this.tsParseList("TypeMembers", this.tsParseTypeMember.bind(this));
        this.expect(4);
        return members;
      }
      tsIsStartOfMappedType() {
        this.next();
        if (this.eat(49)) {
          return this.isContextual(121);
        }
        if (this.isContextual(121)) {
          this.next();
        }
        if (!this.match(0)) {
          return false;
        }
        this.next();
        if (!this.tsIsIdentifier()) {
          return false;
        }
        this.next();
        return this.match(54);
      }
      tsParseMappedType() {
        const node = this.startNode();
        this.expect(2);
        if (this.match(49)) {
          node.readonly = this.state.value;
          this.next();
          this.expectContextual(121);
        } else if (this.eatContextual(121)) {
          node.readonly = true;
        }
        this.expect(0);
        node.key = this.tsParseTypeParameterName();
        node.constraint = this.tsExpectThenParseType(54);
        node.nameType = this.eatContextual(90) ? this.tsParseType() : null;
        this.expect(1);
        if (this.match(49)) {
          node.optional = this.state.value;
          this.next();
          this.expect(13);
        } else if (this.eat(13)) {
          node.optional = true;
        }
        node.typeAnnotation = this.tsTryParseType();
        this.semicolon();
        this.expect(4);
        return this.finishNode(node, "TSMappedType");
      }
      tsParseTupleType() {
        const node = this.startNode();
        node.elementTypes = this.tsParseBracketedList("TupleElementTypes", this.tsParseTupleElementType.bind(this), true, false);
        let seenOptionalElement = false;
        node.elementTypes.forEach((elementNode) => {
          const {
            type
          } = elementNode;
          if (seenOptionalElement && type !== "TSRestType" && type !== "TSOptionalType" && !(type === "TSNamedTupleMember" && elementNode.optional)) {
            this.raise(TSErrors.OptionalTypeBeforeRequired, elementNode);
          }
          seenOptionalElement ||= type === "TSNamedTupleMember" && elementNode.optional || type === "TSOptionalType";
        });
        return this.finishNode(node, "TSTupleType");
      }
      tsParseTupleElementType() {
        const restStartLoc = this.state.startLoc;
        const rest = this.eat(17);
        const {
          startLoc
        } = this.state;
        let labeled;
        let label;
        let optional;
        let type;
        const isWord = tokenIsKeywordOrIdentifier(this.state.type);
        const chAfterWord = isWord ? this.lookaheadCharCode() : null;
        if (chAfterWord === 58) {
          labeled = true;
          optional = false;
          label = this.parseIdentifier(true);
          this.expect(10);
          type = this.tsParseType();
        } else if (chAfterWord === 63) {
          optional = true;
          const wordName = this.state.value;
          const typeOrLabel = this.tsParseNonArrayType();
          if (this.lookaheadCharCode() === 58) {
            labeled = true;
            label = this.createIdentifier(this.startNodeAt(startLoc), wordName);
            this.expect(13);
            this.expect(10);
            type = this.tsParseType();
          } else {
            labeled = false;
            type = typeOrLabel;
            this.expect(13);
          }
        } else {
          type = this.tsParseType();
          optional = this.eat(13);
          labeled = this.eat(10);
        }
        if (labeled) {
          let labeledNode;
          if (label) {
            labeledNode = this.startNodeAt(startLoc);
            labeledNode.optional = optional;
            labeledNode.label = label;
            labeledNode.elementType = type;
            if (this.eat(13)) {
              labeledNode.optional = true;
              this.raise(TSErrors.TupleOptionalAfterType, this.state.lastTokStartLoc);
            }
          } else {
            labeledNode = this.startNodeAt(startLoc);
            labeledNode.optional = optional;
            this.raise(TSErrors.InvalidTupleMemberLabel, type);
            labeledNode.label = type;
            labeledNode.elementType = this.tsParseType();
          }
          type = this.finishNode(labeledNode, "TSNamedTupleMember");
        } else if (optional) {
          const optionalTypeNode = this.startNodeAt(startLoc);
          optionalTypeNode.typeAnnotation = type;
          type = this.finishNode(optionalTypeNode, "TSOptionalType");
        }
        if (rest) {
          const restNode = this.startNodeAt(restStartLoc);
          restNode.typeAnnotation = type;
          type = this.finishNode(restNode, "TSRestType");
        }
        return type;
      }
      tsParseParenthesizedType() {
        const node = this.startNode();
        this.expect(6);
        node.typeAnnotation = this.tsParseType();
        this.expect(7);
        return this.finishNode(node, "TSParenthesizedType");
      }
      tsParseFunctionOrConstructorType(type, abstract) {
        const node = this.startNode();
        if (type === "TSConstructorType") {
          node.abstract = !!abstract;
          if (abstract) this.next();
          this.next();
        }
        this.tsInAllowConditionalTypesContext(() => this.tsFillSignature(15, node));
        return this.finishNode(node, type);
      }
      tsParseLiteralTypeNode() {
        const node = this.startNode();
        switch (this.state.type) {
          case 134:
          case 135:
          case 133:
          case 81:
          case 82:
            node.literal = super.parseExprAtom();
            break;
          default:
            this.unexpected();
        }
        return this.finishNode(node, "TSLiteralType");
      }
      tsParseTemplateLiteralType() {
        const startLoc = this.state.startLoc;
        let curElt = this.parseTemplateElement(false);
        const quasis = [curElt];
        if (curElt.tail) {
          const node = this.startNodeAt(startLoc);
          const literal = this.startNodeAt(startLoc);
          literal.expressions = [];
          literal.quasis = quasis;
          node.literal = this.finishNode(literal, "TemplateLiteral");
          return this.finishNode(node, "TSLiteralType");
        } else {
          const substitutions = [];
          while (!curElt.tail) {
            substitutions.push(this.tsParseType());
            this.readTemplateContinuation();
            quasis.push(curElt = this.parseTemplateElement(false));
          }
          const node = this.startNodeAt(startLoc);
          node.types = substitutions;
          node.quasis = quasis;
          return this.finishNode(node, "TSTemplateLiteralType");
        }
      }
      parseTemplateSubstitution() {
        if (this.state.inType) return this.tsParseType();
        return super.parseTemplateSubstitution();
      }
      tsParseThisTypeOrThisTypePredicate() {
        const thisKeyword = this.tsParseThisTypeNode();
        if (this.isContextual(115) && !this.hasPrecedingLineBreak()) {
          return this.tsParseThisTypePredicate(thisKeyword);
        } else {
          return thisKeyword;
        }
      }
      tsParseNonArrayType() {
        switch (this.state.type) {
          case 133:
          case 134:
          case 135:
          case 81:
          case 82:
            return this.tsParseLiteralTypeNode();
          case 49:
            if (this.state.value === "-") {
              const node = this.startNode();
              const nextToken = this.lookahead();
              if (nextToken.type !== 134 && nextToken.type !== 135) {
                this.unexpected();
              }
              const unary = this.startNode();
              this.next();
              unary.operator = "-";
              unary.prefix = true;
              unary.argument = nextToken.type === 134 ? this.parseNumericLiteral(this.state.value) : this.parseBigIntLiteral(this.state.value);
              node.literal = this.finishNode(unary, "UnaryExpression");
              return this.finishNode(node, "TSLiteralType");
            }
            break;
          case 74:
            return this.tsParseThisTypeOrThisTypePredicate();
          case 83:
            return this.tsParseTypeQuery();
          case 79:
            return this.tsParseImportType();
          case 2:
            return this.tsLookAhead(this.tsIsStartOfMappedType.bind(this)) ? this.tsParseMappedType() : this.tsParseTypeLiteral();
          case 0:
            return this.tsParseTupleType();
          case 6:
            if (!(this.optionFlags & 2048)) {
              const startLoc = this.state.startLoc;
              this.next();
              const type = this.tsParseType();
              this.expect(7);
              this.addExtra(type, "parenthesized", true);
              this.addExtra(type, "parenStart", startLoc.index);
              return type;
            }
            return this.tsParseParenthesizedType();
          case 21:
          case 20:
            return this.tsParseTemplateLiteralType();
          default: {
            const {
              type
            } = this.state;
            if (tokenIsIdentifier(type) || type === 84 || type === 80) {
              const nodeType = type === 84 ? "TSVoidKeyword" : type === 80 ? "TSNullKeyword" : keywordTypeFromName(this.state.value);
              if (nodeType !== void 0 && this.lookaheadCharCode() !== 46) {
                const node = this.startNode();
                this.next();
                return this.finishNode(node, nodeType);
              }
              return this.tsParseTypeReference();
            }
          }
        }
        throw this.unexpected();
      }
      tsParseArrayTypeOrHigher() {
        const {
          startLoc
        } = this.state;
        let type = this.tsParseNonArrayType();
        while (!this.hasPrecedingLineBreak() && this.eat(0)) {
          if (this.match(1)) {
            const node = this.startNodeAt(startLoc);
            node.elementType = type;
            this.expect(1);
            type = this.finishNode(node, "TSArrayType");
          } else {
            const node = this.startNodeAt(startLoc);
            node.objectType = type;
            node.indexType = this.tsParseType();
            this.expect(1);
            type = this.finishNode(node, "TSIndexedAccessType");
          }
        }
        return type;
      }
      tsParseTypeOperator() {
        const node = this.startNode();
        const operator = this.state.value;
        this.next();
        node.operator = operator;
        node.typeAnnotation = this.tsParseTypeOperatorOrHigher();
        if (operator === "readonly") {
          this.tsCheckTypeAnnotationForReadOnly(node);
        }
        return this.finishNode(node, "TSTypeOperator");
      }
      tsCheckTypeAnnotationForReadOnly(node) {
        switch (node.typeAnnotation.type) {
          case "TSTupleType":
          case "TSArrayType":
            return;
          default:
            this.raise(TSErrors.UnexpectedReadonly, node);
        }
      }
      tsParseInferType() {
        const node = this.startNode();
        this.expectContextual(114);
        const typeParameter = this.startNode();
        typeParameter.name = this.tsParseTypeParameterName();
        typeParameter.constraint = this.tsTryParse(() => this.tsParseConstraintForInferType());
        node.typeParameter = this.finishNode(typeParameter, "TSTypeParameter");
        return this.finishNode(node, "TSInferType");
      }
      tsParseConstraintForInferType() {
        if (this.eat(77)) {
          const constraint = this.tsInDisallowConditionalTypesContext(() => this.tsParseType());
          if (this.state.inDisallowConditionalTypesContext || !this.match(13)) {
            return constraint;
          }
        }
      }
      tsParseTypeOperatorOrHigher() {
        const isTypeOperator = tokenIsTSTypeOperator(this.state.type) && !this.state.containsEsc;
        return isTypeOperator ? this.tsParseTypeOperator() : this.isContextual(114) ? this.tsParseInferType() : this.tsInAllowConditionalTypesContext(() => this.tsParseArrayTypeOrHigher());
      }
      tsParseUnionOrIntersectionType(kind, parseConstituentType, operator) {
        const startLoc = this.state.startLoc;
        const hasLeadingOperator = this.eat(operator);
        const first = parseConstituentType();
        if (!hasLeadingOperator && !this.match(operator)) {
          return first;
        }
        const node = this.startNodeAt(startLoc);
        const types2 = [first];
        while (this.eat(operator)) types2.push(parseConstituentType());
        node.types = types2;
        return this.finishNode(node, kind);
      }
      tsParseIntersectionTypeOrHigher() {
        return this.tsParseUnionOrIntersectionType("TSIntersectionType", this.tsParseTypeOperatorOrHigher.bind(this), 41);
      }
      tsParseUnionTypeOrHigher() {
        return this.tsParseUnionOrIntersectionType("TSUnionType", this.tsParseIntersectionTypeOrHigher.bind(this), 39);
      }
      tsIsStartOfFunctionType() {
        if (this.match(43)) {
          return true;
        }
        return this.match(6) && this.tsLookAhead(this.tsIsUnambiguouslyStartOfFunctionType.bind(this));
      }
      tsSkipParameterStart() {
        if (tokenIsIdentifier(this.state.type) || this.match(74)) {
          this.next();
          return true;
        }
        const isObjectPattern = this.match(2);
        if (isObjectPattern || this.match(0)) {
          if (!isObjectPattern) this.next();
          const {
            errors
          } = this.state;
          const previousErrorCount = errors.length;
          const scopeStacksSnapshot = this.snapshotScopeStacks();
          try {
            if (isObjectPattern) {
              this.parseObjectLike(4, true);
            } else {
              super.parseBindingList(1, 93, 1);
            }
            return errors.length === previousErrorCount;
          } catch {
            this.restoreScopeStacks(scopeStacksSnapshot);
            return false;
          }
        }
        return false;
      }
      tsIsUnambiguouslyStartOfFunctionType() {
        this.next();
        if (this.match(7) || this.match(17)) {
          return true;
        }
        if (this.tsSkipParameterStart()) {
          if (this.match(10) || this.match(8) || this.match(13) || this.match(25)) {
            return true;
          }
          if (this.match(7)) {
            this.next();
            if (this.match(15)) {
              return true;
            }
          }
        }
        return false;
      }
      tsParseTypeOrTypePredicateAnnotation(returnToken) {
        return this.tsInType(() => {
          const t = this.startNode();
          this.expect(returnToken);
          const startLoc = this.state.startLoc;
          const asserts = this.match(108) && !!this.tsTryParse(this.tsParseTypePredicateAsserts.bind(this));
          if (asserts && this.match(74)) {
            const node2 = this.startNodeAt(startLoc);
            let thisTypePredicate = this.tsParseThisTypeOrThisTypePredicate();
            if (thisTypePredicate.type === "TSThisType") {
              node2.parameterName = thisTypePredicate;
              node2.asserts = true;
              node2.typeAnnotation = null;
              thisTypePredicate = this.finishNode(node2, "TSTypePredicate");
            } else {
              this.resetStartLocationFromNode(thisTypePredicate, node2);
              thisTypePredicate.asserts = true;
            }
            t.typeAnnotation = thisTypePredicate;
            return this.finishNode(t, "TSTypeAnnotation");
          }
          const typePredicateVariable = this.tsIsIdentifier() && this.tsTryParse(this.tsParseTypePredicatePrefix.bind(this));
          if (!typePredicateVariable) {
            if (!asserts) {
              return this.tsParseTypeAnnotation(false, t);
            }
            const node2 = this.startNodeAt(startLoc);
            node2.parameterName = this.parseIdentifier();
            node2.asserts = asserts;
            node2.typeAnnotation = null;
            t.typeAnnotation = this.finishNode(node2, "TSTypePredicate");
            return this.finishNode(t, "TSTypeAnnotation");
          }
          const node = this.startNodeAt(startLoc);
          const type = this.tsParseTypeAnnotation(false);
          node.parameterName = typePredicateVariable;
          node.typeAnnotation = type;
          node.asserts = asserts;
          t.typeAnnotation = this.finishNode(node, "TSTypePredicate");
          return this.finishNode(t, "TSTypeAnnotation");
        });
      }
      tsTryParseTypeOrTypePredicateAnnotation() {
        if (this.match(10)) {
          return this.tsParseTypeOrTypePredicateAnnotation(10);
        }
      }
      tsTryParseTypeAnnotation() {
        if (this.match(10)) {
          return this.tsParseTypeAnnotation();
        }
      }
      tsTryParseType() {
        return this.tsEatThenParseType(10);
      }
      tsParseTypePredicatePrefix() {
        const id = this.parseIdentifier();
        if (this.isContextual(115) && !this.hasPrecedingLineBreak()) {
          this.next();
          return id;
        }
      }
      tsParseTypePredicateAsserts() {
        if (this.state.type !== 108) {
          return false;
        }
        const containsEsc = this.state.containsEsc;
        this.next();
        if (!tokenIsIdentifier(this.state.type) && !this.match(74)) {
          return false;
        }
        if (containsEsc) {
          this.raise(Errors.InvalidEscapedReservedWord, this.state.lastTokStartLoc, {
            reservedWord: "asserts"
          });
        }
        return true;
      }
      tsParseTypeAnnotation(eatColon = true, t = this.startNode()) {
        this.tsInType(() => {
          if (eatColon) this.expect(10);
          t.typeAnnotation = this.tsParseType();
        });
        return this.finishNode(t, "TSTypeAnnotation");
      }
      tsParseType() {
        assert(this.state.inType);
        const type = this.tsParseNonConditionalType();
        if (this.state.inDisallowConditionalTypesContext || this.hasPrecedingLineBreak() || !this.eat(77)) {
          return type;
        }
        const node = this.startNodeAtNode(type);
        node.checkType = type;
        node.extendsType = this.tsInDisallowConditionalTypesContext(() => this.tsParseNonConditionalType());
        this.expect(13);
        node.trueType = this.tsInAllowConditionalTypesContext(() => this.tsParseType());
        this.expect(10);
        node.falseType = this.tsInAllowConditionalTypesContext(() => this.tsParseType());
        return this.finishNode(node, "TSConditionalType");
      }
      isAbstractConstructorSignature() {
        return this.isContextual(123) && this.isLookaheadContextual("new");
      }
      tsParseNonConditionalType() {
        if (this.tsIsStartOfFunctionType()) {
          return this.tsParseFunctionOrConstructorType("TSFunctionType");
        }
        if (this.match(73)) {
          return this.tsParseFunctionOrConstructorType("TSConstructorType");
        } else if (this.isAbstractConstructorSignature()) {
          return this.tsParseFunctionOrConstructorType("TSConstructorType", true);
        }
        return this.tsParseUnionTypeOrHigher();
      }
      tsParseTypeAssertion() {
        if (this.getPluginOption("typescript", "disallowAmbiguousJSXLike")) {
          this.raise(TSErrors.ReservedTypeAssertion, this.state.startLoc);
        }
        const node = this.startNode();
        node.typeAnnotation = this.tsInType(() => {
          this.next();
          return this.match(71) ? this.tsParseTypeReference() : this.tsParseType();
        });
        this.expect(44);
        this.state.canStartArrow = false;
        node.expression = this.parseMaybeUnary();
        return this.finishNode(node, "TSTypeAssertion");
      }
      tsParseHeritageClause(token) {
        const originalStartLoc = this.state.startLoc;
        const delimitedList = this.tsParseDelimitedList("HeritageClauseElement", () => {
          const expression = (this.state.canStartArrow = false, super.parseExprSubscripts());
          if (!tsIsEntityName(expression)) {
            this.raise(TSErrors.InvalidHeritageClauseType, expression.start, {
              token
            });
          }
          const nodeType = token === "extends" ? "TSInterfaceHeritage" : "TSClassImplements";
          if (expression.type === "TSInstantiationExpression") {
            expression.type = nodeType;
            return expression;
          }
          const node = this.startNodeAtNode(expression);
          node.expression = expression;
          if (this.match(43) || this.match(47)) {
            node.typeArguments = this.tsParseTypeArgumentsInExpression();
          }
          return this.finishNode(node, nodeType);
        });
        if (!delimitedList.length) {
          this.raise(TSErrors.EmptyHeritageClauseType, originalStartLoc, {
            token
          });
        }
        return delimitedList;
      }
      tsParseInterfaceDeclaration(node, properties = {}) {
        if (this.hasFollowingLineBreak()) return null;
        this.expectContextual(128);
        if (properties.declare) node.declare = true;
        if (tokenIsIdentifier(this.state.type)) {
          node.id = this.parseIdentifier();
          this.checkIdentifier(node.id, 130);
        } else {
          node.id = null;
          this.raise(TSErrors.MissingInterfaceName, this.state.startLoc);
        }
        node.typeParameters = this.tsTryParseTypeParameters(this.tsParseInOutConstModifiers);
        if (this.eat(77)) {
          node.extends = this.tsParseHeritageClause("extends");
        }
        const body = this.startNode();
        body.body = this.tsInType(this.tsParseObjectTypeMembers.bind(this));
        node.body = this.finishNode(body, "TSInterfaceBody");
        return this.finishNode(node, "TSInterfaceDeclaration");
      }
      tsParseTypeAliasDeclaration(node) {
        node.id = this.parseIdentifier();
        this.checkIdentifier(node.id, 2);
        node.typeAnnotation = this.tsInType(() => {
          node.typeParameters = this.tsTryParseTypeParameters(this.tsParseInOutModifiers);
          this.expect(25);
          if (this.isContextual(113) && this.lookaheadCharCode() !== 46) {
            const node2 = this.startNode();
            this.next();
            return this.finishNode(node2, "TSIntrinsicKeyword");
          }
          return this.tsParseType();
        });
        this.semicolon();
        return this.finishNode(node, "TSTypeAliasDeclaration");
      }
      tsInTopLevelContext(cb) {
        if (this.curContext() !== types.brace) {
          const oldContext = this.state.context;
          this.state.context = [oldContext[0]];
          try {
            return cb();
          } finally {
            this.state.context = oldContext;
          }
        } else {
          return cb();
        }
      }
      tsInType(cb) {
        const oldInType = this.state.inType;
        this.state.inType = true;
        try {
          return cb();
        } finally {
          this.state.inType = oldInType;
        }
      }
      tsInDisallowConditionalTypesContext(cb) {
        const oldInDisallowConditionalTypesContext = this.state.inDisallowConditionalTypesContext;
        this.state.inDisallowConditionalTypesContext = true;
        try {
          return cb();
        } finally {
          this.state.inDisallowConditionalTypesContext = oldInDisallowConditionalTypesContext;
        }
      }
      tsInAllowConditionalTypesContext(cb) {
        const oldInDisallowConditionalTypesContext = this.state.inDisallowConditionalTypesContext;
        this.state.inDisallowConditionalTypesContext = false;
        try {
          return cb();
        } finally {
          this.state.inDisallowConditionalTypesContext = oldInDisallowConditionalTypesContext;
        }
      }
      tsEatThenParseType(token) {
        if (this.match(token)) {
          return this.tsNextThenParseType();
        }
      }
      tsExpectThenParseType(token) {
        return this.tsInType(() => {
          this.expect(token);
          return this.tsParseType();
        });
      }
      tsNextThenParseType() {
        return this.tsInType(() => {
          this.next();
          return this.tsParseType();
        });
      }
      tsParseEnumMember() {
        const node = this.startNode();
        node.id = this.match(133) ? super.parseStringLiteral(this.state.value) : this.parseIdentifier(true);
        if (this.eat(25)) {
          node.initializer = super.parseMaybeAssignAllowIn();
        }
        return this.finishNode(node, "TSEnumMember");
      }
      tsParseEnumDeclaration(node, properties = {}) {
        if (properties.const) node.const = true;
        if (properties.declare) node.declare = true;
        this.expectContextual(125);
        node.id = this.parseIdentifier();
        this.checkIdentifier(node.id, node.const ? 8971 : 8459);
        node.body = this.tsParseEnumBody();
        return this.finishNode(node, "TSEnumDeclaration");
      }
      tsParseEnumBody() {
        const node = this.startNode();
        this.expect(2);
        node.members = this.tsParseDelimitedList("EnumMembers", this.tsParseEnumMember.bind(this));
        this.expect(4);
        return this.finishNode(node, "TSEnumBody");
      }
      tsParseModuleBlock(isGlobal) {
        const node = this.startNode();
        if (!isGlobal) {
          this.scope.enter(0);
        }
        this.expect(2);
        super.parseBlockOrModuleBlockBody(node.body = [], void 0, true, 4);
        this.next();
        if (!isGlobal) {
          this.scope.exit();
        }
        return this.finishNode(node, "TSModuleBlock");
      }
      tsParseNamespaceDeclaration(node) {
        node.id = this.tsParseEntityName(0);
        if (node.id.type === "Identifier") {
          this.checkIdentifier(node.id, 1024);
        }
        this.scope.enter(2048);
        this.prodParam.enter(0);
        node.body = this.tsParseModuleBlock(false);
        this.prodParam.exit();
        this.scope.exit();
        return this.finishNode(node, "TSModuleDeclaration");
      }
      tsParseAmbientExternalModuleDeclaration(node) {
        const isGlobal = this.isContextual(111);
        if (isGlobal) {
          node.kind = "global";
          node.id = this.parseIdentifier();
        } else {
          node.kind = "module";
          const {
            type,
            value
          } = this.state;
          if (type === 133) {
            node.id = super.parseStringLiteral(value);
          } else if (tokenIsIdentifier(type)) {
            this.raise(TSErrors.InlineModuleDeclarationMustUseString, this.state.startLoc);
            node.id = this.tsParseEntityName(0);
          } else if (type === 2) {
            this.raise(TSErrors.EmptyNamespaceName, this.state.startLoc);
          } else {
            this.raise(TSErrors.InvalidNamespaceName, this.state.startLoc, value);
            node.id = super.parseExprAtom();
          }
        }
        if (this.match(2)) {
          if (!isGlobal) {
            this.scope.enter(1024);
          }
          this.prodParam.enter(0);
          node.body = this.tsParseModuleBlock(isGlobal);
          this.prodParam.exit();
          if (!isGlobal) {
            this.scope.exit();
          }
        } else {
          this.semicolon();
        }
        return this.finishNode(node, "TSModuleDeclaration");
      }
      tsParseImportEqualsDeclaration(node, maybeDefaultIdentifier) {
        node.id = maybeDefaultIdentifier || this.parseIdentifier();
        this.checkIdentifier(node.id, 4096);
        this.expect(25);
        const moduleReference = this.tsParseModuleReference();
        if (node.importKind === "type" && moduleReference.type !== "TSExternalModuleReference") {
          this.raise(TSErrors.ImportAliasHasImportType, moduleReference);
        }
        node.moduleReference = moduleReference;
        this.semicolon();
        return this.finishNode(node, "TSImportEqualsDeclaration");
      }
      tsIsExternalModuleReference() {
        return this.isContextual(118) && this.lookaheadCharCode() === 40;
      }
      tsParseModuleReference() {
        return this.tsIsExternalModuleReference() ? this.tsParseExternalModuleReference() : this.tsParseEntityName(0);
      }
      tsParseExternalModuleReference() {
        const node = this.startNode();
        this.expectContextual(118);
        this.expect(6);
        if (!this.match(133)) {
          this.unexpected();
        }
        node.expression = super.parseExprAtom();
        this.expect(7);
        this.sawUnambiguousESM = true;
        return this.finishNode(node, "TSExternalModuleReference");
      }
      tsLookAhead(f) {
        const state = this.state.clone();
        const res = f();
        this.state = state;
        return res;
      }
      tsTryParseAndCatch(f) {
        const result = this.tryParse((abort) => f() || abort());
        if (result.aborted || !result.node) return;
        if (result.error) this.state = result.failState;
        return result.node;
      }
      tsTryParse(f) {
        const state = this.state.clone();
        const result = f();
        if (result !== void 0 && result !== false) {
          return result;
        }
        this.state = state;
      }
      tsTryParseDeclare(node) {
        if (this.isLineTerminator()) {
          return;
        }
        const startType = this.state.type;
        return this.tsInAmbientContext(() => {
          switch (startType) {
            case 64:
              node.declare = true;
              return super.parseFunctionStatement(node, false, 2);
            case 76:
              node.declare = true;
              return this.parseClass(node, true, false);
            case 125:
              return this.tsParseEnumDeclaration(node, {
                declare: true
              });
            case 111:
              return this.tsParseAmbientExternalModuleDeclaration(node);
            case 97:
              if (this.state.containsEsc) {
                return;
              }
            case 71:
            case 70:
              if (!this.match(71) || !this.isLookaheadContextual("enum")) {
                node.declare = true;
                return this.parseVarStatement(node, this.state.value, true);
              }
              this.expect(71);
              return this.tsParseEnumDeclaration(node, {
                const: true,
                declare: true
              });
            case 106:
              if (this.isUsing()) {
                this.raise(TSErrors.InvalidModifierOnUsingDeclaration, this.state.startLoc, "declare");
                node.declare = true;
                return this.parseVarStatement(node, "using", true);
              }
              break;
            case 93:
              if (this.isAwaitUsing()) {
                this.raise(TSErrors.InvalidModifierOnAwaitUsingDeclaration, this.state.startLoc, "declare");
                node.declare = true;
                this.next();
                return this.parseVarStatement(node, "await using", true);
              }
              break;
            case 128: {
              const result = this.tsParseInterfaceDeclaration(node, {
                declare: true
              });
              if (result) return result;
            }
            default:
              if (tokenIsIdentifier(startType)) {
                return this.tsParseDeclaration(node, this.state.type, true, null);
              }
          }
        });
      }
      tsTryParseExportDeclaration() {
        return this.tsParseDeclaration(this.startNode(), this.state.type, true, null);
      }
      tsParseDeclaration(node, type, next, decorators) {
        switch (type) {
          case 123:
            if (this.tsCheckLineTerminator(next) && (this.match(76) || tokenIsIdentifier(this.state.type))) {
              return this.tsParseAbstractDeclaration(node, decorators);
            }
            break;
          case 126:
            if (this.tsCheckLineTerminator(next)) {
              return this.tsParseAmbientExternalModuleDeclaration(node);
            }
            break;
          case 127:
            if (this.tsCheckLineTerminator(next) && tokenIsIdentifier(this.state.type)) {
              node.kind = "namespace";
              return this.tsParseNamespaceDeclaration(node);
            }
            break;
          case 129:
            if (this.tsCheckLineTerminator(next) && tokenIsIdentifier(this.state.type)) {
              return this.tsParseTypeAliasDeclaration(node);
            }
            break;
        }
      }
      tsCheckLineTerminator(next) {
        if (next) {
          if (this.hasFollowingLineBreak()) return false;
          this.next();
          return true;
        }
        return !this.isLineTerminator();
      }
      tsTryParseGenericAsyncArrowFunction(startLoc) {
        if (!this.match(43)) return;
        const res = this.tsTryParseAndCatch(() => {
          const node = this.startNodeAt(startLoc);
          node.typeParameters = this.tsParseTypeParameters(this.tsParseConstModifier);
          super.parseFunctionParams(node);
          node.returnType = this.tsTryParseTypeOrTypePredicateAnnotation();
          const arrowStartPos = this.offsetToSourcePos(startLoc.index);
          if (node.returnType && this.match(15) && this.tsIsArrowReturnTypeRestrictedAt(arrowStartPos)) {
            this.tsArrowReturnTypeAt.set(arrowStartPos, node.returnType.start);
          }
          this.expect(15);
          return node;
        });
        if (!res) return;
        const startPos = this.offsetToSourcePos(startLoc.index);
        const parse2 = () => res.returnType && this.tsIsArrowReturnTypeRestrictedAt(startPos) ? this.tsParseWithDeferredArrowErrors(() => super.parseArrowExpression(res, null, true)) : super.parseArrowExpression(res, null, true);
        return this.tsIsArrowReturnTypeRestrictedAt(startPos) ? this.tsParseWithRestrictedArrowReturnType(parse2, this.hasPlugin("jsx") || this.state.tsArrowReturnTypeAllowed) : parse2();
      }
      tsParseTypeArgumentsInExpression() {
        if (this.reScan_lt() !== 43) return;
        return this.tsParseTypeArguments();
      }
      tsParseTypeArguments() {
        const node = this.startNode();
        node.params = this.tsInType(() => this.tsInTopLevelContext(() => {
          this.expect(43);
          return this.tsParseDelimitedList("TypeParametersOrArguments", this.tsParseType.bind(this));
        }));
        if (node.params.length === 0) {
          this.raise(TSErrors.EmptyTypeArguments, node);
        } else if (!this.state.inType && this.curContext() === types.brace) {
          this.reScan_lt_gt();
        }
        this.expect(44);
        return this.finishNode(node, "TSTypeParameterInstantiation");
      }
      tsIsDeclarationStart() {
        return tokenIsTSDeclarationStart(this.state.type);
      }
      isExportDefaultSpecifier() {
        if (this.tsIsDeclarationStart()) return false;
        return super.isExportDefaultSpecifier();
      }
      parseBindingElement(flags, decorators) {
        const startLoc = decorators.length ? null : this.state.startLoc;
        const modified = {};
        this.tsParseModifiers(BindingElementModifiers, void 0, modified);
        const accessibility = modified.accessibility;
        const override = modified.override;
        const readonly = modified.readonly;
        if (!(flags & 4) && (accessibility || readonly || override)) {
          this.raise(TSErrors.UnexpectedParameterModifier, startLoc || decorators[0]);
        }
        const startLoc2 = this.state.startLoc;
        const left = this.parseMaybeDefault(startLoc2);
        if (flags & 2) {
          this.parseFunctionParamType(left);
        }
        const elt = this.parseMaybeDefault(startLoc2, left);
        if (accessibility || readonly || override) {
          const pp = startLoc ? this.startNodeAt(startLoc) : this.startNodeAtNode(decorators[0]);
          if (decorators.length) {
            pp.decorators = decorators;
          }
          if (accessibility) pp.accessibility = accessibility;
          if (readonly) pp.readonly = readonly;
          if (override) pp.override = override;
          if (elt.type !== "Identifier" && elt.type !== "AssignmentPattern") {
            this.raise(TSErrors.UnsupportedParameterPropertyKind, startLoc || decorators[0]);
          }
          pp.parameter = elt;
          return this.finishNode(pp, "TSParameterProperty");
        }
        if (decorators.length) {
          left.decorators = decorators;
        }
        return elt;
      }
      isSimpleParameter(node) {
        return node.type === "TSParameterProperty" && super.isSimpleParameter(node.parameter) || super.isSimpleParameter(node);
      }
      tsDisallowOptionalPattern(node) {
        for (const param of node.params) {
          if (param.type !== "Identifier" && param.optional && !this.state.isAmbientContext) {
            this.raise(TSErrors.PatternIsOptional, param);
          }
        }
      }
      setArrowFunctionParameters(node, params, trailingCommaLoc) {
        super.setArrowFunctionParameters(node, params, trailingCommaLoc);
        this.tsDisallowOptionalPattern(node);
      }
      parseFunctionBodyAndFinish(node, type, isMethod = false) {
        if (this.match(10)) {
          node.returnType = this.tsParseTypeOrTypePredicateAnnotation(10);
        }
        const bodilessType = type === "FunctionDeclaration" ? "TSDeclareFunction" : type === "ClassMethod" || type === "ClassPrivateMethod" ? "TSDeclareMethod" : void 0;
        if (bodilessType && !this.match(2) && this.isLineTerminator()) {
          if (bodilessType === "TSDeclareMethod" && node.kind === "constructor") {
            for (const param of node.params) {
              if (param.type === "TSParameterProperty") {
                this.raise(TSErrors.UnexpectedParameterModifier, param);
              } else if (param.type === "AssignmentPattern") {
                this.raise(TSErrors.UnexpectedParameterInitializer, param);
              }
            }
          } else {
            for (const param of node.params) {
              if (param.type === "AssignmentPattern") {
                this.raise(TSErrors.UnexpectedParameterInitializer, param);
              }
            }
          }
          return this.finishNode(node, bodilessType);
        }
        if (bodilessType && this.state.isAmbientContext) {
          this.raise(TSErrors.DeclareFunctionHasImplementation, this.state.startLoc);
          if (bodilessType === "TSDeclareFunction" && node.declare) {
            return super.parseFunctionBodyAndFinish(node, bodilessType, isMethod);
          }
        }
        this.tsDisallowOptionalPattern(node);
        return super.parseFunctionBodyAndFinish(node, type, isMethod);
      }
      registerFunctionStatementId(node) {
        if (!node.body && node.id) {
          this.checkIdentifier(node.id, 1024);
        } else {
          super.registerFunctionStatementId(node);
        }
      }
      tsCheckForInvalidTypeCasts(items) {
        items.forEach((node) => {
          if (node?.type === "TSTypeCastExpression") {
            this.raise(TSErrors.UnexpectedTypeAnnotation, node.typeAnnotation);
          }
        });
      }
      toReferencedList(exprList, isInParens) {
        this.tsCheckForInvalidTypeCasts(exprList);
        return exprList;
      }
      parseArrayLike(close, refExpressionErrors) {
        const node = super.parseArrayLike(close, refExpressionErrors);
        if (node.type === "ArrayExpression") {
          this.tsCheckForInvalidTypeCasts(node.elements);
        }
        return node;
      }
      parseSubscript(base, startLoc, noCalls, state) {
        if (!this.hasPrecedingLineBreak() && this.match(31)) {
          this.state.canStartJSXElement = false;
          this.next();
          const nonNullExpression = this.startNodeAt(startLoc);
          nonNullExpression.expression = base;
          return this.finishNode(nonNullExpression, "TSNonNullExpression");
        }
        let isOptionalCall = false;
        if (this.match(14) && this.lookaheadCharCode() === 60) {
          if (noCalls) {
            state.stop = true;
            return base;
          }
          state.optionalChainMember = isOptionalCall = true;
          this.next();
        }
        if (this.match(43) || this.match(47)) {
          let missingParenErrorLoc;
          let parsingAsyncArrow = true;
          const parseAttempt = () => {
            if (!noCalls && this.atPossibleAsyncArrow(base)) {
              const asyncArrowFn = this.tsTryParseGenericAsyncArrowFunction(startLoc);
              if (asyncArrowFn) {
                state.stop = true;
                return asyncArrowFn;
              }
            }
            parsingAsyncArrow = false;
            const typeArguments = this.tsParseTypeArgumentsInExpression();
            if (!typeArguments) return;
            if (isOptionalCall && !this.match(6)) {
              missingParenErrorLoc = this.state.curPosition();
              return;
            }
            if (tokenIsTemplate(this.state.type)) {
              const result2 = super.parseTaggedTemplateExpression(base, startLoc, state);
              result2.typeArguments = typeArguments;
              return result2;
            }
            if (!noCalls && this.eat(6)) {
              const node2 = this.startNodeAt(startLoc);
              node2.callee = base;
              node2.arguments = this.parseCallExpressionArguments();
              this.tsCheckForInvalidTypeCasts(node2.arguments);
              node2.typeArguments = typeArguments;
              if (state.optionalChainMember) {
                node2.optional = isOptionalCall;
              }
              return this.finishCallExpression(node2, state.optionalChainMember);
            }
            const tokenType = this.state.type;
            if (tokenType === 44 || tokenType === 48 || tokenType !== 6 && tokenType !== 90 && tokenType !== 119 && tokenCanStartExpression(tokenType) && !this.hasPrecedingLineBreak()) {
              return;
            }
            const node = this.startNodeAt(startLoc);
            node.expression = base;
            node.typeArguments = typeArguments;
            return this.finishNode(node, "TSInstantiationExpression");
          };
          const attempt = this.tryParse((abort) => parseAttempt() || abort());
          if (attempt.thrown && parsingAsyncArrow && this.tsShouldKeepArrowErrorAt(attempt.error, this.offsetToSourcePos(startLoc.index))) {
            throw attempt.error;
          }
          const result = attempt.node;
          if (result && attempt.error) this.state = attempt.failState;
          if (missingParenErrorLoc) {
            this.unexpected(missingParenErrorLoc, 6);
          }
          if (result) {
            if (result.type === "TSInstantiationExpression") {
              if (this.match(12) || this.match(14) && this.lookaheadCharCode() !== 40) {
                this.raise(TSErrors.InvalidPropertyAccessAfterInstantiationExpression, this.state.startLoc);
              }
              if (!this.match(12) && !this.match(14)) {
                result.expression = super.stopParseSubscript(base, state);
              }
            }
            return result;
          }
        }
        return super.parseSubscript(base, startLoc, noCalls, state);
      }
      parseNewCallee(node) {
        super.parseNewCallee(node);
        const {
          callee
        } = node;
        if (callee.type === "TSInstantiationExpression" && !callee.extra?.parenthesized) {
          node.typeArguments = callee.typeArguments;
          node.callee = callee.expression;
        }
      }
      parseExprOp(left, leftStartLoc, minPrec) {
        let isSatisfies;
        if (tokenOperatorPrecedence(54) > minPrec && !this.hasPrecedingLineBreak() && (this.isContextual(90) || (isSatisfies = this.isContextual(119)))) {
          const node = this.startNodeAt(leftStartLoc);
          node.expression = left;
          node.typeAnnotation = this.tsInType(() => {
            this.next();
            if (this.match(71)) {
              if (isSatisfies) {
                this.raise(Errors.UnexpectedKeyword, this.state.startLoc, {
                  keyword: "const"
                });
              }
              return this.tsParseTypeReference();
            }
            return this.tsParseType();
          });
          const result = this.finishNode(node, isSatisfies ? "TSSatisfiesExpression" : "TSAsExpression");
          this.reScan_lt_gt();
          return this.parseExprOp(result, leftStartLoc, minPrec);
        }
        return super.parseExprOp(left, leftStartLoc, minPrec);
      }
      checkReservedWord(word, startLoc, checkKeywords, isBinding) {
        if (!this.state.isAmbientContext) {
          super.checkReservedWord(word, startLoc, checkKeywords, isBinding);
        }
      }
      checkDuplicateExports() {
      }
      isPotentialImportPhase(isExport) {
        if (super.isPotentialImportPhase(isExport)) return true;
        if (this.isContextual(129)) {
          const ch = this.lookaheadCharCode();
          return isExport ? ch === 123 || ch === 42 : ch !== 61;
        }
        return !isExport && this.isContextual(83);
      }
      applyImportPhase(node, isExport, phase, loc) {
        super.applyImportPhase(node, isExport, phase, loc);
        if (isExport) {
          node.exportKind = phase === "type" ? "type" : "value";
        } else {
          node.importKind = phase === "type" || phase === "typeof" ? phase : "value";
        }
      }
      parseImport(node) {
        if (this.match(133)) {
          node.importKind = "value";
          if (this.scope.inTSNamespace) {
            this.raise(TSErrors.ImportInTSNamespace, node);
          }
          return super.parseImport(node);
        }
        let importNode;
        if (tokenIsIdentifier(this.state.type) && this.lookaheadCharCode() === 61) {
          node.importKind = "value";
          const result = this.tsParseImportEqualsDeclaration(node);
          if (this.scope.inTSNamespace && result.moduleReference.type === "TSExternalModuleReference") {
            this.raise(TSErrors.ImportInTSNamespace, node);
          }
          return result;
        } else if (this.isContextual(129)) {
          const maybeDefaultIdentifier = this.parseMaybeImportPhase(node, false);
          if (this.lookaheadCharCode() === 61) {
            if (this.scope.inTSNamespace) {
              this.raise(TSErrors.ImportInTSNamespace, node);
            }
            return this.tsParseImportEqualsDeclaration(node, maybeDefaultIdentifier);
          } else {
            importNode = super.parseImportSpecifiersAndAfter(node, maybeDefaultIdentifier);
          }
        } else {
          importNode = super.parseImport(node);
        }
        if (importNode.importKind === "type" && importNode.specifiers.length > 1 && importNode.specifiers[0].type === "ImportDefaultSpecifier") {
          this.raise(TSErrors.TypeImportCannotSpecifyDefaultAndNamed, importNode);
        } else if (this.scope.inTSNamespace) {
          this.raise(TSErrors.ImportInTSNamespace, importNode);
        }
        return importNode;
      }
      parseExport(node, decorators) {
        if (this.match(79)) {
          const nodeImportEquals = this.startNode();
          this.next();
          let maybeDefaultIdentifier = null;
          if (this.isContextual(129) && this.isPotentialImportPhase(false)) {
            maybeDefaultIdentifier = this.parseMaybeImportPhase(nodeImportEquals, false);
          } else {
            nodeImportEquals.importKind = "value";
          }
          const declaration = this.tsParseImportEqualsDeclaration(nodeImportEquals, maybeDefaultIdentifier);
          node.attributes = [];
          node.declaration = declaration;
          node.exportKind = "value";
          node.source = null;
          node.specifiers = [];
          return this.finishNode(node, "ExportNamedDeclaration");
        } else if (this.eat(25)) {
          const assign = node;
          assign.expression = super.parseExpression();
          this.semicolon();
          this.sawUnambiguousESM = true;
          if (this.scope.inTSNamespace) {
            this.raise(TSErrors.ExportAssignmentInTSNamespace, assign);
          }
          return this.finishNode(assign, "TSExportAssignment");
        } else if (this.eatContextual(90)) {
          const decl = node;
          this.expectContextual(127);
          decl.id = this.parseIdentifier();
          this.checkIdentifier(decl.id, 8201);
          this.semicolon();
          if (this.scope.inTSNamespace) {
            this.raise(TSErrors.NamespaceExportInTSNamespace, decl);
          }
          return this.finishNode(decl, "TSNamespaceExportDeclaration");
        } else {
          const result = super.parseExport(node, decorators);
          if (this.scope.inTSNamespace && (result.type !== "ExportNamedDeclaration" || result.source || !result.declaration && !this.state.isAmbientContext)) {
            this.raise(TSErrors.ExportInTSNamespace, result);
          }
          return result;
        }
      }
      isAbstractClass() {
        return this.isContextual(123) && this.isLookaheadContextual("class");
      }
      parseExportDefaultExpression() {
        if (this.isAbstractClass()) {
          const cls = this.startNode();
          this.next();
          cls.abstract = true;
          return this.parseClass(cls, true, true);
        }
        if (this.match(128)) {
          const result = this.tsParseInterfaceDeclaration(this.startNode());
          if (result) return result;
        }
        return super.parseExportDefaultExpression();
      }
      parseVarStatement(node, kind, allowMissingInitializer = false) {
        const {
          isAmbientContext
        } = this.state;
        const declaration = super.parseVarStatement(node, kind, allowMissingInitializer || isAmbientContext);
        if (isAmbientContext && !node.declare && (kind === "using" || kind === "await using")) {
          this.raiseOverwrite(TSErrors.UsingDeclarationInAmbientContext, node, kind);
          return declaration;
        }
        for (const declarator of declaration.declarations) {
          const {
            id,
            init,
            definite
          } = declarator;
          if (definite) {
            if (init) {
              this.raise(TSErrors.DeclaratorDefiniteAssertionWithInitializer, id);
            } else if (!id.typeAnnotation) {
              this.raise(TSErrors.DeclaratorDefiniteAssertionRequiresTypeAnnotation, id);
            }
          }
          if (isAmbientContext && init) {
            if (kind === "var" || kind === "let" || !!id.typeAnnotation) {
              this.raise(TSErrors.InitializerNotAllowedInAmbientContext, init);
            } else if (!isValidAmbientConstInitializer(init, this.hasPlugin("estree"))) {
              this.raise(TSErrors.ConstInitializerMustBeStringOrNumericLiteralOrLiteralEnumReference, init);
            }
          }
        }
        return declaration;
      }
      parseStatementContent(flags, decorators) {
        const allowDeclaration = !!(flags & 2);
        if (!this.state.containsEsc) {
          switch (this.state.type) {
            case 71: {
              if (this.isLookaheadContextual("enum")) {
                const node = this.startNode();
                this.next();
                return this.tsParseEnumDeclaration(node, {
                  const: true
                });
              }
              break;
            }
            case 123:
            case 124: {
              if (this.nextTokenIsIdentifierAndNotTSRelationalOperatorOnSameLine()) {
                const token = this.state.type;
                const node = this.startNode();
                this.next();
                const declaration = token === 124 ? this.tsTryParseDeclare(node) : this.tsParseAbstractDeclaration(node, decorators);
                if (declaration) {
                  if (token === 124) {
                    declaration.declare = true;
                  }
                  return declaration;
                } else {
                  node.expression = this.createIdentifier(this.startNodeAtNode(node), token === 124 ? "declare" : "abstract");
                  this.semicolon(false);
                  return this.finishNode(node, "ExpressionStatement");
                }
              }
              break;
            }
            case 125:
              return this.tsParseEnumDeclaration(this.startNode());
            case 111: {
              const nextCh = this.lookaheadCharCode();
              if (nextCh === 123) {
                const node = this.startNode();
                return this.tsParseAmbientExternalModuleDeclaration(node);
              }
              break;
            }
            case 128: {
              const result = this.tsParseInterfaceDeclaration(this.startNode());
              if (result) {
                if (!allowDeclaration) {
                  this.raise(TSErrors.UnexpectedTypeDeclaration, result, "interface");
                }
                return result;
              }
              break;
            }
            case 126: {
              if (this.nextTokenIsStringLiteralOnSameLine()) {
                const node = this.startNode();
                this.next();
                return this.tsParseDeclaration(node, 126, false, decorators);
              } else if (this.nextTokenIsIdentifierOnSameLine()) {
                this.raise(TSErrors.InlineModuleDeclarationMustUseString, this.state.startLoc);
                const node = this.startNode();
                this.next();
                return this.tsParseDeclaration(node, 127, false, decorators);
              }
              break;
            }
            case 127: {
              if (this.nextTokenIsIdentifierOnSameLine()) {
                const node = this.startNode();
                this.next();
                return this.tsParseDeclaration(node, 127, false, decorators);
              }
              break;
            }
            case 129: {
              if (this.nextTokenIsIdentifierOnSameLine()) {
                const node = this.startNode();
                if (!allowDeclaration) {
                  this.raise(TSErrors.UnexpectedTypeDeclaration, node, "type");
                }
                this.next();
                return this.tsParseTypeAliasDeclaration(node);
              }
              break;
            }
          }
        }
        return super.parseStatementContent(flags, decorators);
      }
      parseAccessModifier() {
        return this.tsParseModifier(AccessModifiers);
      }
      tsHasSomeModifiers(member, modifiers) {
        return modifiers.some((modifier) => {
          if (tsIsAccessModifier(modifier)) {
            return member.accessibility === modifier;
          }
          return !!member[modifier];
        });
      }
      tsIsStartOfStaticBlocks() {
        return this.isContextual(103) && this.lookaheadCharCode() === 123;
      }
      parseClassMember(classBody, member, state) {
        this.tsParseModifiers(ClassMemberModifiers, TSErrors.InvalidModifierOnTypeParameterPositions, member, true);
        const callParseClassMemberWithIsStatic = () => {
          if (this.tsIsStartOfStaticBlocks()) {
            this.next();
            this.next();
            if (this.tsHasSomeModifiers(member, ["declare", "private", "public", "protected", "override", "abstract", "readonly", "static"])) {
              this.raise(TSErrors.StaticBlockCannotHaveModifier, this.state.curPosition());
            }
            super.parseClassStaticBlock(classBody, member);
          } else {
            this.parseClassMemberWithIsStatic(classBody, member, state, !!member.static);
          }
        };
        if (member.declare) {
          this.tsInAmbientContext(callParseClassMemberWithIsStatic);
        } else {
          callParseClassMemberWithIsStatic();
        }
        if (member.decorators && member.decorators.length > 0 && !this.hasPlugin("decorators-legacy")) {
          if (member.type === "TSAbstractMethodDefinition" || member.type === "TSDeclareMethod") {
            this.raise(TSErrors.DecoratorAbstractMethod, member, {
              kind: "abstract method"
            });
          } else if (member.type === "ClassProperty" && member.abstract || member.type === "ClassProperty" && member.declare || member.type === "TSAbstractPropertyDefinition" || member.type === "PropertyDefinition" && member.declare) {
            this.raise(TSErrors.DecoratorAbstractMethod, member, {
              kind: member.declare ? "declare field" : "abstract field"
            });
          }
        }
      }
      parseClassMemberWithIsStatic(classBody, member, state, isStatic) {
        const idx = this.tsTryParseIndexSignature(member);
        if (idx) {
          classBody.body.push(idx);
          if (member.abstract) {
            this.raise(TSErrors.IndexSignatureHasAbstract, member);
          }
          if (member.accessibility) {
            this.raise(TSErrors.IndexSignatureHasAccessibility, member, {
              modifier: member.accessibility
            });
          }
          if (member.declare) {
            this.raise(TSErrors.IndexSignatureHasDeclare, member);
          }
          if (member.override) {
            this.raise(TSErrors.IndexSignatureHasOverride, member);
          }
          return;
        }
        if (!this.state.inAbstractClass && member.abstract) {
          this.raise(TSErrors.NonAbstractClassHasAbstractMethod, member);
        }
        if (member.override) {
          if (!state.hadSuperClass) {
            this.raise(TSErrors.OverrideNotInSubClass, member);
          }
        }
        super.parseClassMemberWithIsStatic(classBody, member, state, isStatic);
      }
      parsePostMemberNameModifiers(methodOrProp) {
        const optional = this.eat(13);
        if (optional) methodOrProp.optional = true;
        if (methodOrProp.readonly && this.match(6)) {
          this.raise(TSErrors.ClassMethodHasReadonly, methodOrProp);
        }
        if (methodOrProp.declare && this.match(6)) {
          this.raise(TSErrors.ClassMethodHasDeclare, methodOrProp);
        }
      }
      shouldParseExportDeclaration() {
        if (this.tsIsDeclarationStart()) return true;
        return super.shouldParseExportDeclaration();
      }
      parseConditional(expr, startLoc, refExpressionErrors) {
        if (!this.match(13)) return expr;
        if (refExpressionErrors != null) {
          const nextCh = this.lookaheadCharCode();
          if (nextCh === 44 || nextCh === 61 || nextCh === 58 || nextCh === 41) {
            this.setOptionalParametersError(refExpressionErrors);
            return expr;
          }
        }
        const startPos = this.offsetToSourcePos(startLoc.index);
        const isRestricted = this.tsIsArrowReturnTypeRestrictedAt(startPos);
        const allowsReturnType = isRestricted && this.state.tsArrowReturnTypeAllowed;
        this.next();
        const node = this.startNodeAt(startLoc);
        node.test = expr;
        node.consequent = this.tsParseWithRestrictedArrowReturnType(() => this.parseMaybeAssignAllowIn());
        this.expect(10);
        node.alternate = isRestricted ? this.tsParseWithRestrictedArrowReturnType(() => this.parseMaybeAssign(), allowsReturnType) : this.parseMaybeAssign();
        return this.finishNode(node, "ConditionalExpression");
      }
      tsIsArrowReturnTypeRestrictedAt(sourcePos) {
        return this.state.tsArrowReturnTypeRestrictionAt === sourcePos;
      }
      tsRestrictArrowReturnTypeAt(sourcePos, allowsReturnType, genericParams = false) {
        this.state.tsArrowReturnTypeRestrictionAt = sourcePos;
        this.state.tsArrowReturnTypeAllowed = allowsReturnType;
        this.state.tsGenericArrowParams = genericParams;
      }
      tsParseWithRestrictedArrowReturnType(parse2, allowsReturnType = false, genericParams = false) {
        const oldAllowed = this.state.tsArrowReturnTypeAllowed;
        const oldGeneric = this.state.tsGenericArrowParams;
        const oldStart = this.state.tsArrowReturnTypeRestrictionAt;
        this.tsRestrictArrowReturnTypeAt(this.state.start, allowsReturnType, genericParams);
        const result = parse2();
        this.state.tsArrowReturnTypeRestrictionAt = oldStart;
        this.state.tsArrowReturnTypeAllowed = oldAllowed;
        this.state.tsGenericArrowParams = oldGeneric;
        return result;
      }
      parseParenItem(node, startLoc) {
        const newNode = super.parseParenItem(node, startLoc);
        if (this.eat(13)) {
          newNode.optional = true;
          this.resetEndLocation(node);
        }
        if (this.match(10)) {
          const typeCastNode = this.startNodeAt(startLoc);
          typeCastNode.expression = node;
          typeCastNode.typeAnnotation = this.tsParseTypeAnnotation();
          return this.finishNode(typeCastNode, "TSTypeCastExpression");
        }
        return node;
      }
      parseExportDeclaration(node) {
        if (!this.state.isAmbientContext && this.isContextual(124)) {
          return this.tsInAmbientContext(() => this.parseExportDeclaration(node));
        }
        const startLoc = this.state.startLoc;
        const isDeclare = this.eatContextual(124);
        if (isDeclare && (this.isContextual(124) || !this.shouldParseExportDeclaration())) {
          throw this.raise(TSErrors.ExpectedAmbientAfterExportDeclare, this.state.startLoc);
        }
        const isIdentifier = tokenIsIdentifier(this.state.type);
        const declaration = isIdentifier && this.tsTryParseExportDeclaration() || super.parseExportDeclaration(node);
        if (!declaration) return null;
        if (declaration.type === "TSInterfaceDeclaration" || declaration.type === "TSTypeAliasDeclaration" || isDeclare) {
          node.exportKind = "type";
        }
        if (isDeclare && declaration.type !== "TSImportEqualsDeclaration") {
          this.resetStartLocation(declaration, startLoc);
          declaration.declare = true;
        }
        return declaration;
      }
      parseClassId(node, isStatement, optionalId, bindingType) {
        if ((!isStatement || optionalId) && this.isContextual(112)) {
          node.id = null;
          return;
        }
        super.parseClassId(node, isStatement, optionalId, node.declare ? 1024 : 8331);
        const typeParameters = this.tsTryParseTypeParameters(this.tsParseInOutConstModifiers);
        if (typeParameters) node.typeParameters = typeParameters;
      }
      parseClassPropertyAnnotation(node) {
        if (!node.optional) {
          if (this.eat(31)) {
            node.definite = true;
          } else if (this.eat(13)) {
            node.optional = true;
          }
        }
        const type = this.tsTryParseTypeAnnotation();
        if (type) node.typeAnnotation = type;
        if (node.definite) {
          if (this.match(25)) {
            this.raise(TSErrors.DeclaratorDefiniteAssertionWithInitializer, node);
          } else if (!type) {
            this.raise(TSErrors.DeclaratorDefiniteAssertionRequiresTypeAnnotation, node);
          }
        }
      }
      parseClassProperty(node) {
        this.parseClassPropertyAnnotation(node);
        if (this.state.isAmbientContext && !(node.readonly && !node.typeAnnotation) && this.match(25)) {
          this.raise(TSErrors.DeclareClassFieldHasInitializer, this.state.startLoc);
        }
        if (node.abstract && this.match(25)) {
          const {
            key
          } = node;
          this.raise(TSErrors.AbstractPropertyHasInitializer, this.state.startLoc, {
            propertyName: key.type === "Identifier" && !node.computed ? key.name : `[${this.input.slice(this.offsetToSourcePos(key.start), this.offsetToSourcePos(key.end))}]`
          });
        }
        return super.parseClassProperty(node);
      }
      parseClassPrivateProperty(node) {
        if (node.abstract) {
          this.raise(TSErrors.PrivateElementHasAbstract, node);
        }
        if (node.accessibility) {
          this.raise(TSErrors.PrivateElementHasAccessibility, node, {
            modifier: node.accessibility
          });
        }
        this.parseClassPropertyAnnotation(node);
        return super.parseClassPrivateProperty(node);
      }
      parseClassAccessorProperty(node) {
        this.parseClassPropertyAnnotation(node);
        if (node.optional) {
          this.raise(TSErrors.AccessorCannotBeOptional, node);
        }
        return super.parseClassAccessorProperty(node);
      }
      pushClassMethod(classBody, method, isGenerator, isAsync, isConstructor, allowsDirectSuper) {
        const typeParameters = this.tsTryParseTypeParameters(this.tsParseConstModifier);
        if (typeParameters && isConstructor) {
          this.raise(TSErrors.ConstructorHasTypeParameters, typeParameters);
        }
        const {
          declare = false,
          kind
        } = method;
        if (declare && (kind === "get" || kind === "set")) {
          this.raise(TSErrors.DeclareAccessor, method, {
            kind
          });
        }
        if (typeParameters) method.typeParameters = typeParameters;
        super.pushClassMethod(classBody, method, isGenerator, isAsync, isConstructor, allowsDirectSuper);
      }
      pushClassPrivateMethod(classBody, method, isGenerator, isAsync) {
        const typeParameters = this.tsTryParseTypeParameters(this.tsParseConstModifier);
        if (typeParameters) method.typeParameters = typeParameters;
        super.pushClassPrivateMethod(classBody, method, isGenerator, isAsync);
      }
      declareClassPrivateMethodInScope(node, kind) {
        if (node.type === "TSDeclareMethod") return;
        if (node.type === "MethodDefinition" && node.value.body == null) {
          return;
        }
        super.declareClassPrivateMethodInScope(node, kind);
      }
      parseClassSuper(node) {
        super.parseClassSuper(node);
        if (node.superClass) {
          if (node.superClass.type === "TSInstantiationExpression") {
            const tsInstantiationExpression = node.superClass;
            const superClass2 = tsInstantiationExpression.expression;
            this.takeSurroundingComments(superClass2, superClass2.start, superClass2.end);
            const superTypeArguments = tsInstantiationExpression.typeArguments;
            this.takeSurroundingComments(superTypeArguments, superTypeArguments.start, superTypeArguments.end);
            node.superClass = superClass2;
            node.superTypeArguments = superTypeArguments;
          } else if (this.match(43) || this.match(47)) {
            node.superTypeArguments = this.tsParseTypeArgumentsInExpression();
          }
        }
        if (this.eatContextual(112)) {
          node.implements = this.tsParseHeritageClause("implements");
        }
      }
      parseObjPropValue(prop, startLoc, isGenerator, isAsync, isPattern, isAccessor, refExpressionErrors) {
        const typeParameters = this.tsTryParseTypeParameters(this.tsParseConstModifier);
        if (typeParameters) prop.typeParameters = typeParameters;
        return super.parseObjPropValue(prop, startLoc, isGenerator, isAsync, isPattern, isAccessor, refExpressionErrors);
      }
      parseFunctionParams(node, isConstructor) {
        const typeParameters = this.tsTryParseTypeParameters(this.tsParseConstModifier);
        if (typeParameters) node.typeParameters = typeParameters;
        super.parseFunctionParams(node, isConstructor);
      }
      parseVarId(decl, kind) {
        super.parseVarId(decl, kind);
        if (decl.id.type === "Identifier" && !this.hasPrecedingLineBreak() && this.eat(31)) {
          decl.definite = true;
        }
        const type = this.tsTryParseTypeAnnotation();
        if (type) {
          decl.id.typeAnnotation = type;
          this.resetEndLocation(decl.id);
        }
      }
      parseMaybeAssign(refExpressionErrors, isParenItem) {
        const startPos = this.state.start;
        if (!this.tsIsArrowReturnTypeRestrictedAt(startPos)) {
          return this.tsParseMaybeAssign(refExpressionErrors, isParenItem);
        }
        const oldStart = this.state.tsArrowReturnTypeRestrictionAt;
        const oldAllowed = this.state.tsArrowReturnTypeAllowed;
        const oldGeneric = this.state.tsGenericArrowParams;
        const node = this.match(6) || this.match(43) || this.isContextual(92) ? this.tsParseMaybeArrowWithRestrictedReturnType(startPos, refExpressionErrors, isParenItem) : this.tsParseMaybeAssign(refExpressionErrors, isParenItem);
        this.state.tsArrowReturnTypeRestrictionAt = oldStart;
        this.state.tsArrowReturnTypeAllowed = oldAllowed;
        this.state.tsGenericArrowParams = oldGeneric;
        return node;
      }
      tsParseWithDeferredArrowErrors(parse2) {
        if (this.optionFlags & 4096) return parse2();
        this.optionFlags |= 4096;
        try {
          return parse2();
        } finally {
          this.optionFlags &= -4097;
        }
      }
      tsShouldKeepArrowErrorAt(error, startPos) {
        if (!this.tsIsArrowReturnTypeRestrictedAt(startPos)) return false;
        const returnTypeStart = this.tsArrowReturnTypeAt.get(startPos);
        return returnTypeStart !== void 0 && !tsIsInvalidArrowParamsError(error, returnTypeStart);
      }
      tsArrowReturnTypeAt = /* @__PURE__ */ new Map();
      tsParseMaybeArrowWithRestrictedReturnType(startPos, refExpressionErrors, isParenItem) {
        if (!this.noArrowAt.has(startPos)) {
          const allowsReturnType = this.state.tsArrowReturnTypeAllowed;
          const parse2 = () => this.tsParseMaybeAssign(refExpressionErrors, isParenItem);
          let state = this.state.clone();
          const {
            tokensLength
          } = state;
          this.tsArrowReturnTypeAt.delete(startPos);
          let result = this.tryParse(parse2, state);
          const returnTypeStart = this.tsArrowReturnTypeAt.get(startPos);
          if (result.thrown && returnTypeStart !== void 0 && !tsIsInvalidArrowParamsError(result.error, returnTypeStart) && !(this.optionFlags & 4096)) {
            state = this.state.clone();
            this.optionFlags |= 4096;
            try {
              result = this.tryParse(parse2, state);
            } finally {
              this.optionFlags &= -4097;
            }
          }
          if (result.thrown) {
            if (!this.tsArrowReturnTypeAt.has(startPos)) throw result.error;
          } else {
            if (result.error) this.state = result.failState;
            const node = result.node;
            if (node.type !== "ArrowFunctionExpression" || !node.returnType || node.extra?.parenthesized) {
              return node;
            }
            const {
              start
            } = node.returnType;
            const hasInvalidParams = result.error != null && this.state.errors.slice(state.errors.length).some((error) => tsIsInvalidArrowParamsError(error, start));
            const isUnambiguous = node.typeParameters ? this.hasPlugin("jsx") : tsHasUnambiguousArrowParams(node.params);
            if (!hasInvalidParams && (allowsReturnType || this.match(10)) || isUnambiguous && !(hasInvalidParams && node.async)) {
              if (result.error && !(this.optionFlags & 4096)) {
                throw result.error;
              }
              return node;
            }
          }
          this.noArrowAt.add(startPos);
          this.state = state;
          this.state.tokensLength = tokensLength;
        }
        return this.tsParseMaybeAssign(refExpressionErrors, isParenItem);
      }
      tsParseMaybeAssign(refExpressionErrors, isParenItem) {
        let state;
        let jsx2;
        let typeCast;
        if (this.hasPlugin("jsx") && (this.match(141) || this.match(43))) {
          state = this.state.clone();
          jsx2 = this.tryParse(() => super.parseMaybeAssign(refExpressionErrors, isParenItem), state);
          if (!jsx2.error) return jsx2.node;
          const {
            context
          } = this.state;
          const currentContext = context[context.length - 1];
          if (currentContext === types.j_oTag || currentContext === types.j_expr) {
            context.pop();
          }
        }
        if (!jsx2?.error && !this.match(43)) {
          return super.parseMaybeAssign(refExpressionErrors, isParenItem);
        }
        if (!state || state === this.state) state = this.state.clone();
        let typeParameters;
        const arrow = this.tryParse((abort) => {
          const startPos = this.state.start;
          if (this.noArrowAt.has(startPos)) abort();
          const allowsReturnType = !this.match(43) || this.state.tsArrowReturnTypeAllowed;
          const isRestricted = this.tsIsArrowReturnTypeRestrictedAt(startPos);
          typeParameters = this.tsParseTypeParameters(this.tsParseConstModifier);
          let expr;
          if (isRestricted) {
            const paramsStartPos = this.state.start;
            this.tsArrowReturnTypeAt.delete(paramsStartPos);
            try {
              expr = this.tsParseWithRestrictedArrowReturnType(() => super.parseMaybeAssign(refExpressionErrors, isParenItem), allowsReturnType, true);
            } finally {
              const returnTypeStart = this.tsArrowReturnTypeAt.get(paramsStartPos);
              if (returnTypeStart !== void 0) {
                this.tsArrowReturnTypeAt.set(startPos, returnTypeStart);
              }
            }
          } else {
            expr = super.parseMaybeAssign(refExpressionErrors, isParenItem);
          }
          if (expr.type !== "ArrowFunctionExpression" || expr.extra?.parenthesized) {
            abort();
          }
          if (typeParameters?.params.length !== 0) {
            this.resetStartLocationFromNode(expr, typeParameters);
          }
          expr.typeParameters = typeParameters;
          if (this.hasPlugin("jsx") && expr.typeParameters.params.length === 1 && !expr.typeParameters.extra?.trailingComma) {
            const parameter = expr.typeParameters.params[0];
            if (!parameter.constraint && !parameter.default) {
              this.raise(TSErrors.SingleTypeParameterWithoutTrailingComma, this.optionFlags & 256 ? createPositionWithColumnOffset(parameter.loc.end, 1) : parameter, {
                typeParameterName: parameter.name.name
              });
            }
          }
          return expr;
        }, state);
        if (jsx2 && arrow.node && arrow.error && !(this.optionFlags & 4096)) {
          throw arrow.error;
        }
        if (arrow.error && this.tsShouldKeepArrowErrorAt(arrow.error, state.start)) {
          if (!arrow.node) throw arrow.error;
          this.state = arrow.failState;
          if (typeParameters) this.reportReservedArrowTypeParam(typeParameters);
          return arrow.node;
        }
        if (!arrow.error && !arrow.aborted) {
          if (typeParameters) this.reportReservedArrowTypeParam(typeParameters);
          return arrow.node;
        }
        if (!jsx2) {
          assert(!this.hasPlugin("jsx"));
          typeCast = this.tryParse(() => super.parseMaybeAssign(refExpressionErrors, isParenItem), state);
          if (!typeCast.error) return typeCast.node;
        }
        if (jsx2?.node) {
          this.state = jsx2.failState;
          return jsx2.node;
        }
        if (arrow.node) {
          this.state = arrow.failState;
          if (typeParameters) this.reportReservedArrowTypeParam(typeParameters);
          return arrow.node;
        }
        if (typeCast?.node) {
          this.state = typeCast.failState;
          return typeCast.node;
        }
        throw jsx2?.error || arrow.error || typeCast?.error;
      }
      reportReservedArrowTypeParam(node) {
        if (node.params.length === 1 && !node.params[0].constraint && !node.extra?.trailingComma && this.getPluginOption("typescript", "disallowAmbiguousJSXLike")) {
          this.raise(TSErrors.ReservedArrowTypeParam, node);
        }
      }
      parseMaybeUnary(refExpressionErrors, sawUnary) {
        if (!this.hasPlugin("jsx") && this.match(43)) {
          return this.tsParseTypeAssertion();
        }
        return super.parseMaybeUnary(refExpressionErrors, sawUnary);
      }
      parseArrow(node) {
        if (this.match(10)) {
          const startPos = this.offsetToSourcePos(node.start);
          if (this.noArrowAt.has(startPos)) return;
          const returnTypeStart = this.sourceToOffsetPos(this.state.start);
          const result = this.tryParse((abort) => {
            const returnType = this.tsParseTypeOrTypePredicateAnnotation(10);
            if (this.canInsertSemicolon() || !this.match(15)) abort();
            return returnType;
          });
          if (result.aborted) return;
          if (!result.thrown) {
            if (result.error) this.state = result.failState;
            node.returnType = result.node;
            if (this.tsIsArrowReturnTypeRestrictedAt(startPos)) {
              this.tsArrowReturnTypeAt.set(startPos, returnTypeStart);
            }
          }
        }
        return super.parseArrow(node);
      }
      parseFunctionParamType(param) {
        if (this.eat(13)) {
          param.optional = true;
        }
        const type = this.tsTryParseTypeAnnotation();
        if (type) param.typeAnnotation = type;
        this.resetEndLocation(param);
        return param;
      }
      isAssignable(node, isBinding) {
        switch (node.type) {
          case "TSTypeCastExpression":
            return this.isAssignable(node.expression, isBinding);
          case "TSParameterProperty":
            return true;
          default:
            return super.isAssignable(node, isBinding);
        }
      }
      toAssignable(node, isLHS = false) {
        if (tsIsTypeCast(node)) {
          if (isLHS) {
            this.expressionScope.recordArrowParameterBindingError(TSErrors.UnexpectedTypeCastInParameter, node);
          } else {
            this.raiseOnce(TSErrors.UnexpectedTypeCastInParameter, node);
          }
          this.toAssignable(node.expression, isLHS);
          return;
        }
        switch (node.type) {
          case "ParenthesizedExpression":
            this.toAssignableParenthesizedExpression(node, isLHS);
            break;
          case "AssignmentExpression":
            if (!isLHS && node.left.type === "TSTypeCastExpression") {
              node.left = this.typeCastToParameter(node.left);
            }
          default:
            super.toAssignable(node, isLHS);
        }
      }
      toAssignableParenthesizedExpression(node, isLHS) {
        if (tsIsTypeCast(node.expression) || node.expression.type === "ParenthesizedExpression") {
          this.toAssignable(node.expression, isLHS);
        } else {
          super.toAssignable(node, isLHS);
        }
      }
      checkToRestConversion(node, allowPattern) {
        if (tsIsTypeCast(node)) {
          this.checkToRestConversion(node.expression, false);
        } else {
          super.checkToRestConversion(node, allowPattern);
        }
      }
      isValidLVal(type, disallowCallExpression, isUnparenthesizedInAssign, binding) {
        switch (type) {
          case "TSTypeCastExpression":
            return true;
          case "TSParameterProperty":
            return "parameter";
          case "TSNonNullExpression":
            return "expression";
          case "TSAsExpression":
          case "TSSatisfiesExpression":
          case "TSTypeAssertion":
            return (binding !== 64 || !isUnparenthesizedInAssign) && ["expression", true];
          default:
            return super.isValidLVal(type, disallowCallExpression, isUnparenthesizedInAssign, binding);
        }
      }
      parseBindingAtom() {
        if (this.state.type === 74) {
          return this.parseIdentifier(true);
        }
        return super.parseBindingAtom();
      }
      parseMaybeDecoratorArguments(expr, startLoc) {
        if (this.match(43) || this.match(47)) {
          const typeArguments = this.tsParseTypeArgumentsInExpression();
          if (this.match(6)) {
            const call = super.parseMaybeDecoratorArguments(expr, startLoc);
            call.typeArguments = typeArguments;
            return call;
          }
          this.unexpected(null, 6);
        }
        return super.parseMaybeDecoratorArguments(expr, startLoc);
      }
      checkCommaAfterRest(close) {
        if (this.state.isAmbientContext && this.match(8) && this.lookaheadCharCode() === close) {
          this.next();
          return false;
        }
        return super.checkCommaAfterRest(close);
      }
      isClassMethod() {
        return this.match(43) || super.isClassMethod();
      }
      isClassProperty() {
        return this.match(31) || this.match(10) || super.isClassProperty();
      }
      parseMaybeDefault(startLoc, left) {
        const node = super.parseMaybeDefault(startLoc, left);
        if (node.type === "AssignmentPattern" && node.typeAnnotation && node.right.start < node.typeAnnotation.start) {
          this.raise(TSErrors.TypeAnnotationAfterAssign, node.typeAnnotation);
        }
        return node;
      }
      getTokenFromCode(code2) {
        if (this.state.inType) {
          if (code2 === 62) {
            this.finishOp(44, 1);
            return;
          }
          if (code2 === 60) {
            this.finishOp(43, 1);
            return;
          }
        }
        super.getTokenFromCode(code2);
      }
      reScan_lt_gt() {
        const {
          type
        } = this.state;
        if (type === 43) {
          this.state.pos -= 1;
          this.readToken_lt();
        } else if (type === 44) {
          this.state.pos -= 1;
          this.readToken_gt();
        }
      }
      reScan_lt() {
        const {
          type
        } = this.state;
        if (type === 47) {
          this.state.pos -= 2;
          this.finishOp(43, 1);
          return 43;
        }
        return type;
      }
      toAssignableListItem(exprList, index, isLHS) {
        const node = exprList[index];
        if (node.type === "TSTypeCastExpression") {
          exprList[index] = this.typeCastToParameter(node);
        }
        super.toAssignableListItem(exprList, index, isLHS);
      }
      typeCastToParameter(node) {
        node.expression.typeAnnotation = node.typeAnnotation;
        this.resetEndLocationFromNode(node.expression, node.typeAnnotation);
        return node.expression;
      }
      shouldParseArrow(params) {
        if (this.match(10)) {
          return params.every((expr) => this.isAssignable(expr, true));
        }
        return super.shouldParseArrow(params);
      }
      parseAsyncArrowHead(startLoc) {
        if (!this.match(10)) return super.parseAsyncArrowHead(startLoc);
        const returnTypeStart = this.sourceToOffsetPos(this.state.start);
        const result = this.tryParse((abort) => {
          const returnType = this.tsParseTypeAnnotation();
          if (!this.match(15)) abort();
          return returnType;
        });
        if (result.aborted || result.thrown) return void 0;
        if (result.error) this.state = result.failState;
        const startPos = this.offsetToSourcePos(startLoc.index);
        if (this.tsIsArrowReturnTypeRestrictedAt(startPos)) {
          this.tsArrowReturnTypeAt.set(startPos, returnTypeStart);
        }
        const node = this.startNodeAt(startLoc);
        node.returnType = result.node;
        return node;
      }
      atPossibleAsyncArrow(base) {
        return super.atPossibleAsyncArrow(base) && !this.noArrowAt.has(this.offsetToSourcePos(base.start));
      }
      parseMaybeConditional(refExpressionErrors) {
        if (!this.tsIsArrowReturnTypeRestrictedAt(this.state.start)) {
          return super.parseMaybeConditional(refExpressionErrors);
        }
        const allowsReturnType = this.state.tsArrowReturnTypeAllowed;
        const expr = super.parseMaybeConditional(refExpressionErrors);
        if (tokenIsAssignment(this.state.type)) {
          this.tsRestrictArrowReturnTypeAt(this.nextTokenStart(), allowsReturnType);
        }
        return expr;
      }
      parseArrowExpression(node, params, isAsync, trailingCommaLoc) {
        const startPos = this.offsetToSourcePos(node.start);
        if (this.tsIsArrowReturnTypeRestrictedAt(startPos)) {
          const genericParams = this.state.tsGenericArrowParams;
          const parse2 = () => super.parseArrowExpression(node, params, isAsync, trailingCommaLoc);
          return this.tsParseWithRestrictedArrowReturnType(genericParams && node.returnType ? () => this.tsParseWithDeferredArrowErrors(parse2) : parse2, this.state.tsArrowReturnTypeAllowed || !genericParams && tsHasUnambiguousArrowParams(params));
        }
        return super.parseArrowExpression(node, params, isAsync, trailingCommaLoc);
      }
      canHaveLeadingDecorator() {
        return super.canHaveLeadingDecorator() || this.isAbstractClass();
      }
      jsxParseOpeningElementAfterName(node) {
        if (this.match(43) || this.match(47)) {
          const typeArguments = this.tsTryParseAndCatch(() => this.tsParseTypeArgumentsInExpression());
          if (typeArguments) {
            node.typeArguments = typeArguments;
          }
        }
        return super.jsxParseOpeningElementAfterName(node);
      }
      getGetterSetterExpectedParamCount(method) {
        const baseCount = super.getGetterSetterExpectedParamCount(method);
        const params = this.getObjectOrClassMethodParams(method);
        const firstParam = params[0];
        const hasContextParam = firstParam && this.isThisParam(firstParam);
        return hasContextParam ? baseCount + 1 : baseCount;
      }
      parseCatchClauseParam() {
        const param = super.parseCatchClauseParam();
        const type = this.tsTryParseTypeAnnotation();
        if (type) {
          param.typeAnnotation = type;
          this.resetEndLocation(param);
        }
        return param;
      }
      tsInAmbientContext(cb) {
        const {
          isAmbientContext: oldIsAmbientContext,
          strict: oldStrict
        } = this.state;
        this.state.isAmbientContext = true;
        this.state.strict = false;
        try {
          return cb();
        } finally {
          this.state.isAmbientContext = oldIsAmbientContext;
          this.state.strict = oldStrict;
        }
      }
      parseClass(node, isStatement, optionalId) {
        const oldInAbstractClass = this.state.inAbstractClass;
        this.state.inAbstractClass = !!node.abstract;
        try {
          return super.parseClass(node, isStatement, optionalId);
        } finally {
          this.state.inAbstractClass = oldInAbstractClass;
        }
      }
      tsParseAbstractDeclaration(node, decorators) {
        if (this.match(76)) {
          node.abstract = true;
          return this.maybeTakeDecorators(decorators, this.parseClass(node, true, false));
        } else if (this.isContextual(128)) {
          if (!this.hasFollowingLineBreak()) {
            node.abstract = true;
            this.raise(TSErrors.NonClassMethodPropertyHasAbstractModifier, node);
            return this.tsParseInterfaceDeclaration(node);
          } else {
            return null;
          }
        }
        throw this.unexpected(null, 76);
      }
      parseMethod(node, isGenerator, isAsync, isConstructor, allowDirectSuper, type, inClassScope) {
        const method = super.parseMethod(node, isGenerator, isAsync, isConstructor, allowDirectSuper, type, inClassScope);
        if (method.abstract || method.type === "TSAbstractMethodDefinition") {
          const hasEstreePlugin = this.hasPlugin("estree");
          const methodFn = hasEstreePlugin ? method.value : method;
          if (methodFn.body) {
            const {
              key
            } = method;
            this.raise(TSErrors.AbstractMethodHasImplementation, method, {
              methodName: key.type === "Identifier" && !method.computed ? key.name : `[${this.input.slice(this.offsetToSourcePos(key.start), this.offsetToSourcePos(key.end))}]`
            });
          }
        }
        return method;
      }
      tsParseTypeParameterName() {
        return this.parseIdentifier();
      }
      shouldParseAsAmbientContext() {
        return !!this.getPluginOption("typescript", "dts");
      }
      parse() {
        if (this.shouldParseAsAmbientContext()) {
          this.state.isAmbientContext = true;
        }
        return super.parse();
      }
      getExpression() {
        if (this.shouldParseAsAmbientContext()) {
          this.state.isAmbientContext = true;
        }
        return super.getExpression();
      }
      parseExportSpecifier(node, isString, isInTypeExport, isMaybeTypeOnly) {
        if (!isString && isMaybeTypeOnly) {
          this.parseTypeOnlyExportSpecifier(node, isInTypeExport);
          return this.finishNode(node, "ExportSpecifier");
        }
        node.exportKind = "value";
        return super.parseExportSpecifier(node, isString, isInTypeExport, isMaybeTypeOnly);
      }
      parseImportSpecifier(specifier, importedIsString, isInTypeOnlyImport, isMaybeTypeOnly) {
        if (!importedIsString && isMaybeTypeOnly) {
          this.parseTypeOnlyImportSpecifier(specifier);
          return this.finishNode(specifier, "ImportSpecifier");
        }
        specifier.importKind = "value";
        return super.parseImportSpecifier(specifier, importedIsString, isInTypeOnlyImport, isMaybeTypeOnly);
      }
      checkImportSpecifier(specifier, isInTypeOnlyImport) {
        const hasTypeSpecifier = specifier.importKind === "type";
        if (hasTypeSpecifier && isInTypeOnlyImport) {
          this.raise(TSErrors.TypeModifierIsUsedInTypeImports, specifier);
        }
        super.checkImportSpecifier(specifier, isInTypeOnlyImport, hasTypeSpecifier || isInTypeOnlyImport ? 4098 : 4096);
      }
      parseTypeOnlyImportSpecifier(node) {
        let leftOfAs = node.imported;
        let hasTypeSpecifier = false;
        if (this.isContextual(90)) {
          const firstAs = this.parseIdentifier();
          if (this.isContextual(90)) {
            const secondAs = this.parseIdentifier();
            if (tokenIsKeywordOrIdentifier(this.state.type)) {
              hasTypeSpecifier = true;
              leftOfAs = firstAs;
              node.local = this.parseIdentifier();
            } else {
              node.local = secondAs;
            }
          } else if (tokenIsKeywordOrIdentifier(this.state.type)) {
            node.local = this.parseIdentifier();
          } else {
            hasTypeSpecifier = true;
            leftOfAs = firstAs;
          }
        } else if (this.tsIsStartOfModuleExportName()) {
          hasTypeSpecifier = true;
          leftOfAs = this.parseModuleExportName();
        }
        node.imported = leftOfAs;
        node.importKind = hasTypeSpecifier ? "type" : "value";
        node.local ??= this.eatContextual(90) ? this.parseIdentifier() : this.cloneIdentifier(node.imported);
      }
      parseTypeOnlyExportSpecifier(node, isInTypeOnly) {
        const local = node.local;
        let hasTypeSpecifier = false;
        if (this.isContextual(90)) {
          const firstAs = this.parseIdentifier();
          if (this.isContextual(90)) {
            const secondAs = this.parseIdentifier();
            if (this.tsIsStartOfModuleExportName()) {
              hasTypeSpecifier = true;
              node.local = firstAs;
              node.exported = this.parseModuleExportName();
            } else {
              node.exported = secondAs;
            }
          } else if (this.tsIsStartOfModuleExportName()) {
            node.exported = this.parseModuleExportName();
          } else {
            hasTypeSpecifier = true;
            node.local = firstAs;
          }
        } else if (this.tsIsStartOfModuleExportName()) {
          hasTypeSpecifier = true;
          node.local = this.parseModuleExportName();
        }
        if (hasTypeSpecifier && isInTypeOnly) {
          this.raise(TSErrors.TypeModifierIsUsedInTypeExports, local);
        }
        node.exportKind = hasTypeSpecifier ? "type" : "value";
        node.exported ??= this.eatContextual(90) ? this.parseModuleExportName() : this.isStringModuleExportName(node.local) ? this.cloneStringLiteral(node.local) : this.cloneIdentifier(node.local);
      }
      tsIsStartOfModuleExportName() {
        return tokenIsKeywordOrIdentifier(this.state.type) || this.match(133);
      }
      fillOptionalPropertiesForTSESLint(node) {
        switch (node.type) {
          case "ImportDeclaration":
            node.phase ??= null;
            return;
          case "ExpressionStatement":
            node.directive ??= void 0;
            return;
          case "RestElement":
            node.value = void 0;
          case "Identifier":
          case "ArrayPattern":
          case "AssignmentPattern":
          case "ObjectPattern":
            node.decorators ??= [];
            node.optional ??= false;
            node.typeAnnotation ??= void 0;
            return;
          case "TSParameterProperty":
            node.accessibility ??= void 0;
            node.decorators ??= [];
            node.override ??= false;
            node.readonly ??= false;
            node.static ??= false;
            return;
          case "TSEmptyBodyFunctionExpression":
            node.body = null;
          case "TSDeclareFunction":
          case "FunctionDeclaration":
          case "FunctionExpression":
          case "ClassMethod":
          case "ClassPrivateMethod":
            node.declare ??= false;
            node.returnType ??= void 0;
            node.typeParameters ??= void 0;
            return;
          case "Property":
            node.optional ??= false;
            return;
          case "TSMethodSignature":
          case "TSPropertySignature":
            node.optional ??= false;
          case "TSIndexSignature":
            node.accessibility ??= void 0;
            node.readonly ??= false;
            node.static ??= false;
            return;
          case "TSAbstractPropertyDefinition":
          case "PropertyDefinition":
          case "TSAbstractAccessorProperty":
          case "AccessorProperty":
            node.declare ??= false;
            node.definite ??= false;
            node.readonly ??= false;
            node.typeAnnotation ??= void 0;
          case "TSAbstractMethodDefinition":
          case "MethodDefinition":
            node.accessibility ??= void 0;
            node.decorators ??= [];
            node.override ??= false;
            node.optional ??= false;
            return;
          case "ClassExpression":
            node.id ??= null;
          case "ClassDeclaration":
            node.abstract ??= false;
            node.declare ??= false;
            node.decorators ??= [];
            node.implements ??= [];
            node.superTypeArguments ??= void 0;
            node.typeParameters ??= void 0;
            return;
          case "TSTypeAliasDeclaration":
          case "VariableDeclaration":
            node.declare ??= false;
            return;
          case "VariableDeclarator":
            node.definite ??= false;
            return;
          case "TSEnumDeclaration":
            node.const ??= false;
            node.declare ??= false;
            return;
          case "TSEnumMember":
            node.computed ??= false;
            return;
          case "TSImportType":
            node.qualifier ??= null;
            node.options ??= null;
            node.typeArguments ??= null;
            return;
          case "TSInterfaceDeclaration":
            node.declare ??= false;
            node.extends ??= [];
            return;
          case "TSMappedType":
            node.optional ??= false;
            node.readonly ??= void 0;
            return;
          case "TSModuleDeclaration":
            node.declare ??= false;
            node.global ??= node.kind === "global";
            return;
          case "TSTypeParameter":
            node.const ??= false;
            node.in ??= false;
            node.out ??= false;
            return;
        }
      }
      chStartsBindingIdentifierAndNotRelationalOperator(ch, pos) {
        if (isIdentifierStart(ch)) {
          keywordAndTSRelationalOperator.lastIndex = pos;
          if (keywordAndTSRelationalOperator.test(this.input)) {
            const endCh = this.codePointAtPos(keywordAndTSRelationalOperator.lastIndex);
            if (!isIdentifierChar(endCh) && endCh !== 92) {
              return false;
            }
          }
          return true;
        } else if (ch === 92) {
          return true;
        } else {
          return false;
        }
      }
      nextTokenIsIdentifierAndNotTSRelationalOperatorOnSameLine() {
        const next = this.nextTokenInLineStart();
        const nextCh = this.codePointAtPos(next);
        return this.chStartsBindingIdentifierAndNotRelationalOperator(nextCh, next);
      }
      nextTokenIsStringLiteralOnSameLine() {
        const next = this.nextTokenInLineStart();
        const nextCh = this.codePointAtPos(next);
        return nextCh === 34 || nextCh === 39;
      }
    };
    PlaceholderErrorTemplates = {
      ClassNameIsRequired: "A class name is required.",
      UnexpectedSpace: "Unexpected space in placeholder."
    };
    PlaceholderErrors = ParseErrorEnum`placeholders`(PlaceholderErrorTemplates);
    placeholders = (superClass) => class PlaceholdersParserMixin extends superClass {
      parsePlaceholder(expectedNode) {
        if (this.match(132)) {
          const node = this.startNode();
          this.next();
          this.assertNoSpace();
          node.name = super.parseIdentifier(true);
          this.assertNoSpace();
          this.expect(132);
          return this.finishPlaceholder(node, expectedNode);
        }
      }
      finishPlaceholder(node, expectedNode) {
        let placeholder = node;
        if (!placeholder.expectedNode || !placeholder.type) {
          placeholder = this.finishNode(placeholder, "Placeholder");
        }
        placeholder.expectedNode = expectedNode;
        return placeholder;
      }
      getTokenFromCode(code2) {
        if (code2 === 37 && this.input.charCodeAt(this.state.pos + 1) === 37) {
          this.finishOp(132, 2);
        } else {
          super.getTokenFromCode(code2);
        }
      }
      parseExprAtom(refExpressionErrors) {
        return this.parsePlaceholder("Expression") || super.parseExprAtom(refExpressionErrors);
      }
      parseIdentifier(liberal) {
        return this.parsePlaceholder("Identifier") || super.parseIdentifier(liberal);
      }
      checkReservedWord(word, startLoc, checkKeywords, isBinding) {
        if (word !== void 0) {
          super.checkReservedWord(word, startLoc, checkKeywords, isBinding);
        }
      }
      cloneIdentifier(node) {
        const cloned = super.cloneIdentifier(node);
        if (cloned.type === "Placeholder") {
          cloned.expectedNode = node.expectedNode;
        }
        return cloned;
      }
      cloneStringLiteral(node) {
        if (node.type === "Placeholder") {
          return this.cloneIdentifier(node);
        }
        return super.cloneStringLiteral(node);
      }
      parseBindingAtom() {
        return this.parsePlaceholder("Pattern") || super.parseBindingAtom();
      }
      isValidLVal(type, disallowCallExpression, isParenthesized, binding) {
        return type === "Placeholder" || super.isValidLVal(type, disallowCallExpression, isParenthesized, binding);
      }
      toAssignable(node, isLHS) {
        if (node && node.type === "Placeholder" && node.expectedNode === "Expression") {
          node.expectedNode = "Pattern";
        } else {
          super.toAssignable(node, isLHS);
        }
      }
      chStartsBindingIdentifier(ch, pos) {
        if (super.chStartsBindingIdentifier(ch, pos)) {
          return true;
        }
        const next = this.nextTokenStart();
        if (this.input.charCodeAt(next) === 37 && this.input.charCodeAt(next + 1) === 37) {
          return true;
        }
        return false;
      }
      verifyBreakContinue(node, isBreak) {
        if (node.label?.type === "Placeholder") return;
        super.verifyBreakContinue(node, isBreak);
      }
      parseExpressionStatement(node, expr, flags) {
        if (expr.type !== "Placeholder" || expr.extra?.parenthesized) {
          return super.parseExpressionStatement(node, expr, flags);
        }
        if (this.match(10)) {
          const stmt = node;
          stmt.label = this.finishPlaceholder(expr, "Identifier");
          this.next();
          stmt.body = flags & 8 ? super.parseStatementOrSloppyAnnexBFunctionDeclaration(true) : super.parseStatement();
          return this.finishNode(stmt, "LabeledStatement");
        }
        this.semicolon();
        const stmtPlaceholder = node;
        stmtPlaceholder.name = expr.name;
        return this.finishPlaceholder(stmtPlaceholder, "Statement");
      }
      parseBlock(createNewLexicalScope) {
        return this.parsePlaceholder("BlockStatement") || super.parseBlock(createNewLexicalScope);
      }
      parseFunctionId(requireId) {
        return this.parsePlaceholder("Identifier") || super.parseFunctionId(requireId);
      }
      parseClass(node, isStatement, optionalId) {
        const type = isStatement ? "ClassDeclaration" : "ClassExpression";
        this.next();
        const oldStrict = this.state.strict;
        const placeholder = this.parsePlaceholder("Identifier");
        if (placeholder) {
          if (this.match(77) || this.match(132) || this.match(2)) {
            node.id = placeholder;
          } else if (optionalId || !isStatement) {
            node.id = null;
            node.body = this.finishPlaceholder(placeholder, "ClassBody");
            return this.finishNode(node, type);
          } else {
            throw this.raise(PlaceholderErrors.ClassNameIsRequired, this.state.startLoc);
          }
        } else {
          this.parseClassId(node, isStatement, optionalId);
        }
        super.parseClassSuper(node);
        node.body = this.parsePlaceholder("ClassBody") || super.parseClassBody(!!node.superClass, oldStrict);
        return this.finishNode(node, type);
      }
      parseExport(node, decorators) {
        const placeholder = this.parsePlaceholder("Identifier");
        if (!placeholder) return super.parseExport(node, decorators);
        const node2 = node;
        if (!this.isContextual(95) && !this.match(8)) {
          node2.specifiers = [];
          node2.source = null;
          node2.declaration = this.finishPlaceholder(placeholder, "Declaration");
          return this.finishNode(node2, "ExportNamedDeclaration");
        }
        this.expectPlugin("exportDefaultFrom");
        const specifier = this.startNode();
        specifier.exported = placeholder;
        node2.specifiers = [this.finishNode(specifier, "ExportDefaultSpecifier")];
        return super.parseExport(node2, decorators);
      }
      isExportDefaultSpecifier() {
        if (this.match(61)) {
          const next = this.nextTokenStart();
          if (this.isUnparsedContextual(next, "from")) {
            if (this.input.startsWith(tokenLabelName(132), this.hasPlugin("exportDefaultFrom") ? this.nextTokenStartSince(next + 4) : this.nextTokenInLineStartSince(next + 4))) {
              return true;
            }
          }
        }
        return super.isExportDefaultSpecifier();
      }
      maybeParseExportDefaultSpecifier(node, maybeDefaultIdentifier) {
        if (node.specifiers?.length) {
          return true;
        }
        return super.maybeParseExportDefaultSpecifier(node, maybeDefaultIdentifier);
      }
      checkNamedExport() {
      }
      parseImport(node) {
        const placeholder = this.parsePlaceholder("Identifier");
        if (!placeholder) return super.parseImport(node);
        node.specifiers = [];
        if (!this.isContextual(95) && !this.match(8)) {
          node.source = this.finishPlaceholder(placeholder, "StringLiteral");
          this.maybeParseImportAttributes(node);
          this.semicolon();
          this.sawUnambiguousESM = true;
          return this.finishNode(node, "ImportDeclaration");
        }
        const specifier = this.startNodeAtNode(placeholder);
        specifier.local = placeholder;
        node.specifiers.push(this.finishNode(specifier, "ImportDefaultSpecifier"));
        if (this.eat(8)) {
          const hasStarImport = this.maybeParseStarImportSpecifier(node);
          if (!hasStarImport) this.parseNamedOrFilteredImportSpecifiers(node);
        }
        this.expectContextual(95);
        return super.parseImportSourceAndAttributes(node);
      }
      parseImportSource() {
        return this.parsePlaceholder("StringLiteral") || super.parseImportSource();
      }
      assertNoSpace() {
        if (this.state.start > this.offsetToSourcePos(this.state.lastTokEndLoc.index)) {
          this.raise(PlaceholderErrors.UnexpectedSpace, this.state.lastTokEndLoc);
        }
      }
    };
    v8intrinsic = (superClass) => class V8IntrinsicMixin extends superClass {
      parseV8Intrinsic() {
        if (this.match(50)) {
          const v8IntrinsicStartLoc = this.state.startLoc;
          const node = this.startNode();
          this.next();
          if (tokenIsIdentifier(this.state.type)) {
            this.setLoc(this.state.startLoc);
            const name = this.parseIdentifierName();
            const identifier = this.createIdentifier(node, name);
            this.castNodeTo(identifier, "V8IntrinsicIdentifier");
            if (this.match(6)) {
              return identifier;
            }
          }
          this.unexpected(v8IntrinsicStartLoc);
        }
      }
      parseExprAtom(refExpressionErrors) {
        return this.parseV8Intrinsic() || super.parseExprAtom(refExpressionErrors);
      }
    };
    PIPELINE_PROPOSALS = ["fsharp", "hack"];
    TOPIC_TOKENS = ["^^", "@@", "^", "%", "#"];
    mixinPlugins = {
      estree,
      jsx,
      flow,
      typescript,
      v8intrinsic,
      placeholders
    };
    mixinPluginNames = Object.keys(mixinPlugins);
    Parser = class extends StatementParser {
      constructor(options, input, pluginsMap) {
        const normalizedOptions = getOptions(options);
        super(normalizedOptions, input);
        this.options = normalizedOptions;
        this.initializeScopes();
        this.plugins = pluginsMap;
        this.filename = normalizedOptions.sourceFilename;
        this.startIndex = normalizedOptions.startIndex;
        let optionFlags = 0;
        if (normalizedOptions.allowAwaitOutsideFunction) {
          optionFlags |= 1;
        }
        if (normalizedOptions.allowReturnOutsideFunction) {
          optionFlags |= 2;
        }
        if (normalizedOptions.allowImportExportEverywhere) {
          optionFlags |= 8;
        }
        if (normalizedOptions.allowSuperOutsideMethod) {
          optionFlags |= 16;
        }
        if (normalizedOptions.allowUndeclaredExports) {
          optionFlags |= 64;
        }
        if (normalizedOptions.allowNewTargetOutsideFunction) {
          optionFlags |= 4;
        }
        if (normalizedOptions.allowYieldOutsideFunction) {
          optionFlags |= 32;
        }
        if (normalizedOptions.ranges) {
          optionFlags |= 128;
        }
        if (normalizedOptions.locations === true) {
          optionFlags |= 256;
        }
        if (normalizedOptions.tokens) {
          optionFlags |= 512;
        }
        if (normalizedOptions.createImportExpressions) {
          optionFlags |= 1024;
        }
        if (normalizedOptions.createParenthesizedExpressions) {
          optionFlags |= 2048;
        }
        if (normalizedOptions.errorRecovery) {
          optionFlags |= 4096;
        }
        if (normalizedOptions.attachComment) {
          optionFlags |= 8192;
        }
        if (normalizedOptions.annexB) {
          optionFlags |= 16384;
        }
        this.optionFlags = optionFlags;
      }
      getScopeHandler() {
        return ScopeHandler;
      }
      parse() {
        this.enterInitialScopes();
        const file = this.startNode();
        const program = this.startNode();
        this.nextToken();
        file.errors = [];
        const result = this.parseTopLevel(file, program);
        result.errors = this.state.errors;
        result.comments.length = this.state.commentsLen;
        return result;
      }
    };
    tokTypes = generateExportedTokenTypes(tt);
    parserClassCache = /* @__PURE__ */ new Map();
  }
});

// src/engine/fixes/js-ast.ts
function parseJs(path, content) {
  const ts = /\.(ts|tsx|mts|cts)$/.test(path);
  const jsx2 = !/\.(ts|mts|cts)$/.test(path);
  return parse(content, {
    sourceType: "unambiguous",
    allowReturnOutsideFunction: true,
    plugins: [...ts ? ["typescript"] : [], ...jsx2 ? ["jsx"] : []]
  });
}
function walk(node, fn, parent = null) {
  if (!node || typeof node.type !== "string") return;
  if (fn(node, parent) === false) return;
  for (const key of Object.keys(node)) {
    if (key === "loc" || key === "start" || key === "end" || key === "leadingComments" || key === "trailingComments" || key === "innerComments") continue;
    const v = node[key];
    if (Array.isArray(v)) for (const c of v) walk(c, fn, node);
    else if (v && typeof v === "object" && typeof v.type === "string") walk(v, fn, node);
  }
}
function identifiers(node) {
  const out = /* @__PURE__ */ new Set();
  walk(node, (n) => {
    if (n.type === "Identifier") out.add(n.name);
  });
  return out;
}
function fresh(base, taken) {
  if (!taken.has(base)) {
    taken.add(base);
    return base;
  }
  for (let i = 2; ; i++) {
    const name = `${base}${i}`;
    if (!taken.has(name)) {
      taken.add(name);
      return name;
    }
  }
}
var src, isFunction;
var init_js_ast = __esm({
  "src/engine/fixes/js-ast.ts"() {
    "use strict";
    init_lib();
    src = (content, n) => content.slice(n.start, n.end);
    isFunction = (n) => ["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression", "ObjectMethod", "ClassMethod", "ClassPrivateMethod"].includes(n.type) && n.body?.type === "BlockStatement";
  }
});

// src/engine/functions.ts
function functionsIn(content, code2, lang) {
  switch (lang) {
    case "js":
      return jsFunctions(content);
    case "python":
      return pyFunctions(content, code2);
    case "go":
      return goFunctions(content, code2);
    case "java":
    case "csharp":
      return cFamilyMethods(content, code2, lang);
    default:
      return [];
  }
}
function enclosing(fns, offset) {
  let best = null;
  for (const f of fns) if (f.start <= offset && offset < f.end && (!best || f.end - f.start < best.end - best.start)) best = f;
  return best;
}
function jsFunctions(content) {
  let ast;
  try {
    ast = parseJs("f.js", content);
  } catch {
    return [];
  }
  const out = [];
  walk(ast, (n) => {
    if (n.type !== "FunctionDeclaration" || !n.id || n.body?.type !== "BlockStatement") return;
    out.push({
      name: n.id.name,
      start: n.start,
      end: n.end,
      bodyStart: n.body.start + 1,
      header: content.slice(n.start, n.body.start + 1),
      params: n.params.map((p) => p.type === "Identifier" ? p.name : p.type === "AssignmentPattern" && p.left.type === "Identifier" ? p.left.name : "?"),
      expression: false
    });
  });
  return out;
}
function pyFunctions(content, code2) {
  const out = [];
  const re = /^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/gm;
  let m;
  while (m = re.exec(code2)) {
    const indent = m[1].length;
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "python");
    if (close < 0) continue;
    const colon = code2.indexOf(":", close);
    if (colon < 0 || code2.slice(close + 1, colon).includes("\n")) continue;
    let end = code2.indexOf("\n", colon);
    if (end < 0) end = code2.length;
    let cursor = end;
    while (cursor < code2.length) {
      const next = code2.indexOf("\n", cursor + 1);
      const line = code2.slice(cursor + 1, next < 0 ? code2.length : next);
      if (line.trim()) {
        if ((line.match(/^[ \t]*/)?.[0].length ?? 0) <= indent) break;
        end = next < 0 ? code2.length : next;
      }
      if (next < 0) break;
      cursor = next;
    }
    out.push({
      name: m[2],
      start: m.index + indent,
      end,
      bodyStart: colon + 1,
      header: content.slice(m.index + indent, colon + 1),
      params: paramNames(code2, open2, close, "python"),
      expression: false
    });
  }
  return out;
}
function goFunctions(content, code2) {
  const out = [];
  const re = /^func[ \t]+(?:\([^)]*\)[ \t]*)?(\w+)[ \t]*\(/gm;
  let m;
  while (m = re.exec(code2)) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "go");
    if (close < 0) continue;
    const brace = /\{[ \t]*\n/.exec(code2.slice(close));
    if (!brace) continue;
    const bodyOpen = close + brace.index;
    const end = matchBracket(code2, bodyOpen, "go");
    if (end < 0) continue;
    out.push({ name: m[1], start: m.index, end: end + 1, bodyStart: bodyOpen + 1, header: content.slice(m.index, bodyOpen + 1), params: paramNames(code2, open2, close, "go"), expression: false });
  }
  return out;
}
function cFamilyMethods(content, code2, lang) {
  const out = [];
  const re = /^([ \t]*)((?:[\w<>[\],.?]+[ \t]+)+)(\w+)[ \t]*\(/gm;
  let m;
  while (m = re.exec(code2)) {
    const words = m[2].trim().split(/\s+/);
    if (NOT_METHODS.has(m[3]) || words.some((w) => NOT_METHODS.has(w) || w === "class" || w === "interface" || w === "record" || w === "enum")) continue;
    const start = m.index + m[1].length;
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, lang);
    if (close < 0) continue;
    const after = code2.slice(close + 1);
    const arrow = lang === "csharp" ? /^\s*=>/.exec(after) : null;
    if (arrow) {
      let i = close + 1 + arrow[0].length;
      let end2 = -1;
      while (i < code2.length) {
        const ch = code2[i];
        if ("([{".includes(ch)) {
          const c = matchBracket(code2, i, lang);
          if (c < 0) break;
          i = c + 1;
          continue;
        }
        if (ch === '"' || ch === "'") {
          i = skipQuoted(code2, i);
          continue;
        }
        if (ch === ";") {
          end2 = i + 1;
          break;
        }
        i++;
      }
      if (end2 < 0) continue;
      const bodyStart = close + 1 + arrow[0].length;
      out.push({ name: m[3], start, end: end2, bodyStart, header: content.slice(start, bodyStart), params: paramNames(code2, open2, close, lang), expression: true });
      continue;
    }
    const brace = code2.indexOf("{", close);
    if (brace < 0) continue;
    const between = code2.slice(close + 1, brace);
    if (!(lang === "java" ? /^\s*(throws\s+[\w.,\s]+)?$/ : /^\s*(where\s[^{;]*)?$/).test(between)) continue;
    const end = matchBracket(code2, brace, lang);
    if (end < 0) continue;
    out.push({ name: m[3], start, end: end + 1, bodyStart: brace + 1, header: content.slice(start, brace + 1), params: paramNames(code2, open2, close, lang), expression: false });
  }
  return out;
}
function skipQuoted(code2, i) {
  const q = code2[i];
  let k = i + 1;
  while (k < code2.length && code2[k] !== q && code2[k] !== "\n") k += code2[k] === "\\" ? 2 : 1;
  return k + 1;
}
function paramNames(code2, open2, close, lang) {
  return splitArgs(code2, open2, close, lang).map(([a, b]) => {
    let p = code2.slice(a, b).replace(/=[\s\S]*$/, "");
    if (lang === "python") p = p.split(":")[0];
    const ids = p.replace(/@\w+(\([^)]*\))?/g, "").match(/[A-Za-z_]\w*/g) ?? ["?"];
    return lang === "go" || lang === "python" ? ids[0] : ids[ids.length - 1];
  });
}
function legacySpans(content, code2, lang) {
  if (!content.includes(LEGACY_MARKER) || !FN_LANGUAGES.includes(lang)) return [];
  const fns = functionsIn(content, code2, lang);
  const spans = [];
  let idx = content.indexOf(LEGACY_MARKER);
  while (idx >= 0) {
    const lineEnd = content.indexOf("\n", idx);
    if (lineEnd >= 0) {
      const next = /\S/.exec(content.slice(lineEnd + 1));
      if (next) {
        const at = lineEnd + 1 + next.index;
        const lineStartAt = content.lastIndexOf("\n", at - 1) + 1;
        const fn = fns.find((f) => content.lastIndexOf("\n", f.start - 1) + 1 === lineStartAt);
        if (fn) spans.push([fn.start, fn.end]);
      }
    }
    idx = content.indexOf(LEGACY_MARKER, idx + LEGACY_MARKER.length);
  }
  return spans;
}
var FN_LANGUAGES, NOT_METHODS, LEGACY_MARKER;
var init_functions = __esm({
  "src/engine/functions.ts"() {
    "use strict";
    init_js_ast();
    init_source();
    FN_LANGUAGES = ["js", "python", "go", "java", "csharp"];
    NOT_METHODS = /* @__PURE__ */ new Set(["if", "for", "while", "switch", "catch", "return", "new", "else", "using", "lock", "foreach", "throw", "synchronized", "try", "do", "base", "this", "nameof", "typeof", "sizeof", "default", "when"]);
    LEGACY_MARKER = "keytate-fix:legacy-read";
  }
});

// src/engine/scan.ts
function riskScore(tier, severity, contexts) {
  if (severity === "info") return 0;
  const ctx = contexts.reduce((s, c) => s + CONTEXT_ADD[c], 0);
  return Math.min(100, TIER_BASE[tier] + SEVERITY_ADD[severity] + ctx);
}
function toFinding(file, raw) {
  const line = lineOf(file.content, raw.offset);
  const text = lineText(file.content, line);
  const contexts = file.language === "lockfile" ? [] : dataContexts(file.path, window(file.content, line, 10, 10));
  const snippet = raw.data?.maskAll ? maskSnippet(text.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, (_m, q) => `${q}********${q}`)) : maskSnippet(text);
  return {
    fingerprint: fingerprint(raw.ruleId, file.path, raw.match.replace(/\s+/g, " ")),
    ruleId: raw.ruleId,
    category: raw.category,
    tier: raw.tier,
    severity: raw.severity,
    title: raw.title,
    detail: raw.detail,
    file: file.path,
    line,
    snippet,
    language: file.language,
    contexts,
    score: riskScore(raw.tier, raw.severity, contexts),
    fix: raw.fix,
    asset: raw.asset,
    data: raw.data
  };
}
function scanFile(file, facts) {
  const ctx = { file, code: stripComments(file.content, file.language), facts };
  const seen = /* @__PURE__ */ new Set();
  const nth = /* @__PURE__ */ new Map();
  const out = [];
  const raws = RULES[file.language](ctx).sort((a, b) => a.offset - b.offset);
  const legacy = legacySpans(file.content, ctx.code, file.language);
  for (const found of raws) {
    const raw = legacy.some(([a, b]) => found.offset >= a && found.offset < b) ? {
      ...found,
      ruleId: `${found.ruleId}.legacy-read`,
      severity: "info",
      title: `Legacy read path: ${found.title}`,
      detail: "Kept on purpose so data written before a Keytate Fix migration can still be read or verified. New data does not use it. Delete it once the migration note in the PR says the old data is gone.",
      fix: { kind: "none" }
    } : found;
    const f = toFinding(file, raw);
    const key = `${raw.ruleId}:${raw.offset}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const n = nth.get(f.fingerprint) ?? 0;
    nth.set(f.fingerprint, n + 1);
    if (n > 0) f.fingerprint = fingerprint(f.fingerprint, n);
    out.push(f);
  }
  return out;
}
function rankFindings(findings) {
  return [...findings].sort(
    (a, b) => TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier) || b.score - a.score || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.file.localeCompare(b.file) || a.line - b.line
  );
}
async function scanRepo(root, opts = {}) {
  const walked = await walkRepo(root);
  const facts = collectFacts(walked.files, walked.facts);
  const findings = [];
  for (const file of walked.files) {
    opts.onFile?.(file.path);
    findings.push(...scanFile(file, facts));
  }
  return {
    findings: rankFindings(findings),
    facts,
    filesScanned: walked.scanned,
    filesSkipped: walked.skipped,
    touchedFiles: [...new Set(findings.map((f) => f.file))],
    files: walked.files
  };
}
var RULES, TIER_BASE, SEVERITY_ADD, CONTEXT_ADD;
var init_scan = __esm({
  "src/engine/scan.ts"() {
    "use strict";
    init_context();
    init_facts();
    init_files();
    init_config();
    init_deps();
    init_csharp();
    init_go();
    init_java();
    init_js();
    init_python();
    init_functions();
    init_source();
    init_types();
    RULES = {
      js: jsRules,
      python: pythonRules,
      go: goRules,
      java: javaRules,
      csharp: csharpRules,
      nginx: nginxRules,
      apache: apacheRules,
      caddy: caddyRules,
      openssl: opensslRules,
      dockerfile: dockerfileRules,
      lockfile: depRules
    };
    TIER_BASE = { broken: 60, exposed: 40, quantum: 15 };
    SEVERITY_ADD = { critical: 30, high: 20, medium: 10, low: 4, info: 0 };
    CONTEXT_ADD = { auth: 10, payments: 12, pii: 8 };
  }
});

// src/engine/fixes/assist-guard.ts
function lcs(a, b) {
  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i2 = n - 1; i2 >= 0; i2--) for (let j2 = m - 1; j2 >= 0; j2--) dp[i2][j2] = a[i2] === b[j2] ? dp[i2 + 1][j2 + 1] + 1 : Math.max(dp[i2 + 1][j2], dp[i2][j2 + 1]);
  const out = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push([i, j]);
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) i++;
    else j++;
  }
  return out;
}
function assistedDraftAllowed(original, draft, flaggedLines) {
  if (original.language !== "js") return { ok: false, reason: "model drafts are only accepted for JavaScript and TypeScript" };
  try {
    parseJs(original.path, draft);
  } catch {
    return { ok: false, reason: "draft does not parse" };
  }
  const a = original.content.split("\n");
  const b = draft.split("\n");
  if (a.length * b.length > 4e6) return { ok: false, reason: "file too large to compare" };
  const pairs = lcs(a, b);
  const keptA = new Set(pairs.map(([i]) => i));
  const keptB = new Set(pairs.map(([, j]) => j));
  const near = (line0) => flaggedLines.some((f) => Math.abs(f - 1 - line0) <= 2);
  const removed = a.map((l, i) => [l, i]).filter(([, i]) => !keptA.has(i));
  const added = b.map((l, j) => [l, j]).filter(([, j]) => !keptB.has(j));
  if (removed.length + added.length > flaggedLines.length * 4 + 2) return { ok: false, reason: "draft changes more lines than the flagged ones" };
  for (const [, i] of removed) if (!near(i)) return { ok: false, reason: `draft removes line ${i + 1}, which is not near a flagged line` };
  const anchorOf = (j) => {
    let prev = -1;
    for (const [i, jj] of pairs) {
      if (jj < j) prev = i;
      else break;
    }
    return prev + 1;
  };
  const allowedIds = /* @__PURE__ */ new Set([...ALLOWED_IDENTIFIERS, ...KEYWORDS, ...vocabulary(removed.map(([l]) => l)).ids]);
  const allowedStrings = /* @__PURE__ */ new Set([...ALLOWED_STRINGS, ...vocabulary(removed.map(([l]) => l)).strings]);
  for (const [line, j] of added) {
    if (CRYPTO_IMPORT.test(line)) continue;
    if (!near(anchorOf(j)) && !near(anchorOf(j) - 1)) return { ok: false, reason: `draft adds code away from the flagged lines (draft line ${j + 1})` };
    if (/\bimport\s*\(/.test(line)) return { ok: false, reason: "draft adds a dynamic import" };
    const v = vocabulary([line]);
    const badId = v.ids.find((id) => !allowedIds.has(id));
    if (badId) return { ok: false, reason: `draft introduces \`${badId}\`, which is not part of the allowed fix` };
    const badStr = v.strings.find((s) => !allowedStrings.has(s));
    if (badStr !== void 0) return { ok: false, reason: "draft introduces a new string literal" };
  }
  return { ok: true };
}
var ALLOWED_IDENTIFIERS, ALLOWED_STRINGS, CRYPTO_IMPORT, KEYWORDS, vocabulary;
var init_assist_guard = __esm({
  "src/engine/fixes/assist-guard.ts"() {
    "use strict";
    init_source();
    init_js_ast();
    ALLOWED_IDENTIFIERS = /* @__PURE__ */ new Set([
      "crypto",
      "nodeCrypto",
      "randomBytes",
      "randomInt",
      "randomUUID",
      "getRandomValues",
      "toString",
      "slice",
      "substring",
      "padStart",
      "require",
      "import",
      "from",
      "as",
      "const",
      "let",
      "var",
      "return",
      "new",
      "Buffer",
      "Number",
      "BigInt",
      "Uint32Array",
      "Uint8Array",
      "length",
      "readUInt32BE",
      "join",
      "map",
      "Array"
    ]);
    ALLOWED_STRINGS = /* @__PURE__ */ new Set(["hex", "base64", "base64url", "node:crypto", "crypto"]);
    CRYPTO_IMPORT = /^\s*(?:import\s+(?:\*\s+as\s+\w+|\{[^}]*\}|\w+)\s+from\s+['"](?:node:)?crypto['"]|(?:const|let|var)\s+(?:\w+|\{[^}]*\})\s*=\s*require\(\s*['"](?:node:)?crypto['"]\s*\))\s*;?\s*$/;
    KEYWORDS = /* @__PURE__ */ new Set(["if", "else", "true", "false", "null", "undefined", "typeof", "of", "in", "for", "while", "function", "this"]);
    vocabulary = (lines7) => {
      const code2 = stripComments(lines7.join("\n"), "js");
      const strings = [...code2.matchAll(/(["'`])((?:\\.|(?!\1).)*)\1/g)].map((m) => m[2]);
      const ids = code2.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, " ").match(/[A-Za-z_$][\w$]*/g) ?? [];
      return { strings, ids };
    };
  }
});

// src/engine/fixes/types.ts
function lineStart(content, line) {
  let off = 0;
  for (let i = 1; i < line; i++) {
    const n = content.indexOf("\n", off);
    if (n === -1) return content.length;
    off = n + 1;
  }
  return off;
}
function replaceLine(content, file, line, fn) {
  const start = lineStart(content, line);
  const endIdx = content.indexOf("\n", start);
  const end = endIdx === -1 ? content.length : endIdx;
  const before = content.slice(start, end);
  const after = fn(before);
  if (after === before) return { content, change: null };
  return { content: content.slice(0, start) + after + content.slice(end), change: { file, line, before: before.trim(), after: after.trim() } };
}
function editLines(file, lines7, fn) {
  let content = file.content;
  const changes = [];
  for (const line of [...new Set(lines7)].sort((a, b) => b - a)) {
    const r = replaceLine(content, file.path, line, (t) => fn(t, line));
    content = r.content;
    if (r.change) changes.push(r.change);
  }
  return { content, changes: changes.reverse() };
}
function quoteOf(content) {
  const s = (content.match(/'/g) ?? []).length;
  const d = (content.match(/"/g) ?? []).length;
  return s > d ? "'" : '"';
}
function semiOf(content) {
  const lines7 = content.split("\n").filter((l) => /\S/.test(l) && !/[{}(\[,]\s*$/.test(l));
  const withSemi = lines7.filter((l) => /;\s*$/.test(l)).length;
  return withSemi * 2 >= lines7.length ? ";" : "";
}
function indentOf(text) {
  return text.match(/^[ \t]*/)?.[0] ?? "";
}
var ok, fail;
var init_types2 = __esm({
  "src/engine/fixes/types.ts"() {
    "use strict";
    ok = (content, changes, notes, extra = {}) => ({ ok: true, content, changes, notes, ...extra });
    fail = (error) => ({ ok: false, error });
  }
});

// src/engine/fixes/config.ts
function lineEdit(fn, notes) {
  return (file, findings) => {
    const r = editLines(file, lines(findings), fn);
    return r.changes.length ? ok(r.content, r.changes, notes) : fail("directive not found on the flagged lines");
  };
}
function caddyCiphers(file, findings) {
  const r = editLines(file, lines(findings), (t) => {
    const m = t.match(/^(\s*ciphers\s+)(.+)$/);
    if (!m) return t;
    const kept = m[2].trim().split(/\s+/).filter((c) => !/_RC4_|_3DES_|_CBC_SHA$/.test(c));
    return kept.length ? `${m[1]}${kept.join(" ")}` : `${indentOf(t)}# Keytate Fix: weak ciphers removed; Caddy's defaults apply. Was: ${t.trim()}`;
  });
  return r.changes.length ? ok(r.content, r.changes) : fail("ciphers directive not found");
}
function caddyHybridPq(file, findings, facts) {
  const modern = facts.caddyVersion != null && !versionLt(facts.caddyVersion, "2.10");
  const r = editLines(file, lines(findings), (t) => {
    const m = t.match(/^(\s*curves\s+)(.+)$/);
    if (!m) return t;
    if (modern) return `${m[1]}x25519mlkem768 ${m[2].trim()}`;
    return `${indentOf(t)}# Keytate Fix: curves removed so Caddy's defaults apply (X25519MLKEM768 from Caddy 2.10). Was: ${t.trim()}`;
  });
  return r.changes.length ? ok(r.content, r.changes, [modern ? `The caddy:${facts.caddyVersion} image supports x25519mlkem768, so it is listed first.` : "Caddy 2.10 and later include X25519MLKEM768 in their defaults.", NOTE_PQ]) : fail("curves directive not found");
}
var lines, NOTE_TLS, NOTE_PQ, nginxProtocols, nginxCiphers, nginxHybridPq, apacheProtocols, apacheCiphers, removeLine, caddyProtocols, opensslMinProtocol, tlsMinFlag, rsaBits;
var init_config2 = __esm({
  "src/engine/fixes/config.ts"() {
    "use strict";
    init_assets();
    init_util();
    init_types2();
    lines = (fs) => fs.map((f) => f.line);
    NOTE_TLS = "Clients limited to TLS 1.0 or 1.1 (Android 4.3 and older, IE on Windows 7 without updates) can no longer connect.";
    NOTE_PQ = "If the curve list was pinned for a compliance profile (for example FIPS P-256 only), close this PR.";
    nginxProtocols = lineEdit((t) => t.replace(/ssl_protocols\s+[^;]+;/, "ssl_protocols TLSv1.2 TLSv1.3;"), [NOTE_TLS]);
    nginxCiphers = lineEdit((t) => t.replace(/ssl_ciphers\s+[^;]+;/, `ssl_ciphers ${MOZILLA_INTERMEDIATE};`));
    nginxHybridPq = lineEdit(
      (t) => `${indentOf(t)}# Keytate Fix: ssl_ecdh_curve removed so OpenSSL's default groups apply (X25519MLKEM768 on OpenSSL 3.5+). Was: ${t.trim()}`,
      ["nginx then uses OpenSSL's default groups. On OpenSSL 3.5 or later (Alpine 3.22+, Debian 13+, Ubuntu 25.04+) that includes X25519MLKEM768; on older OpenSSL it stays X25519 and P-256.", NOTE_PQ]
    );
    apacheProtocols = lineEdit((t) => t.replace(/SSLProtocol\s+.+$/, "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"), [NOTE_TLS]);
    apacheCiphers = lineEdit((t) => t.replace(/SSLCipherSuite\s+(?:SSL\s+)?.+$/, `SSLCipherSuite ${MOZILLA_INTERMEDIATE}`));
    removeLine = lineEdit((t) => `${indentOf(t)}# Keytate Fix: removed so the TLS library's default groups apply (X25519MLKEM768 on OpenSSL 3.5+). Was: ${t.trim()}`, [NOTE_PQ]);
    caddyProtocols = lineEdit(
      (t) => t.replace(/protocols\s+(\S+)(?:\s+(\S+))?/, (_m, _min, max) => max && !/tls1\.[01]$/i.test(max) ? `protocols tls1.2 ${max}` : "protocols tls1.2"),
      [NOTE_TLS]
    );
    opensslMinProtocol = lineEdit((t) => t.replace(/(MinProtocol\s*=\s*)\S+/, "$1TLSv1.2"), [NOTE_TLS]);
    tlsMinFlag = lineEdit((t) => t.replace(/--tls-min-v1\.[01]\b/g, "--tls-min-v1.2"), [NOTE_TLS]);
    rsaBits = lineEdit(
      (t) => t.replace(/(\bgenrsa\b[^\n&|;]*?\s)(\d{3,4})\b/, (m, a, n) => Number(n) < 2048 ? `${a}3072` : m).replace(/(-newkey\s+rsa:)(\d{3,4})\b/, (m, a, n) => Number(n) < 2048 ? `${a}3072` : m),
      ["Only newly generated keys change."]
    );
  }
});

// src/engine/fixes/compat.ts
function legacyName(lang, name) {
  if (lang === "python") return `_${name.replace(/^_+/, "")}_legacy`;
  if (lang === "go") return `${name[0].toLowerCase()}${name.slice(1)}Legacy`;
  return `${name}Legacy`;
}
function hasPrefix(lang, expr, q = '"') {
  switch (lang) {
    case "js":
      return `String(${expr}).startsWith(${q}${VERSION_PREFIX}${q})`;
    case "python":
      return `str(${expr}).startswith("${VERSION_PREFIX}")`;
    case "go":
      return `strings.HasPrefix(${expr}, "${VERSION_PREFIX}")`;
    case "java":
      return `${expr}.startsWith("${VERSION_PREFIX}")`;
    case "csharp":
      return `${expr}.StartsWith("${VERSION_PREFIX}", System.StringComparison.Ordinal)`;
  }
}
function choose(lang, cond, a, b) {
  if (lang === "python") return `(${a} if ${cond} else ${b})`;
  if (lang === "go") return `func() string { if ${cond} { return ${a} }; return ${b} }()`;
  return `(${cond} ? ${a} : ${b})`;
}
function legacyCopy(content, fn, lang, newName, note) {
  const indent = indentAt(content, fn.start);
  let text = content.slice(fn.start, fn.end);
  const at = fn.header.search(new RegExp(`\\b${fn.name}\\b`));
  let head = text.slice(0, at);
  if (lang === "java" || lang === "csharp") head = /\b(public|protected|internal)\b/.test(head) ? head.replace(/\b(public|protected|internal)\b/, "private") : `private ${head}`;
  text = head + newName + text.slice(at + fn.name.length);
  const gap = lang === "python" && indent === "" ? "\n\n\n" : "\n\n";
  return `${gap}${indent}${COMMENT[lang]} ${LEGACY_MARKER} ${note}
${indent}${text}`;
}
function lineFirst(content, line) {
  const at = lineStart(content, line);
  return at + (/^[ \t]*/.exec(content.slice(at))?.[0].length ?? 0);
}
function applyEdits(text, edits) {
  const sorted = [...edits].sort((a, b) => b.start - a.start || b.end - b.start - (a.end - a.start));
  let out = text;
  for (const e of sorted) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  return out;
}
function freshInput(content, line) {
  const ls = content.split("\n");
  return FRESH_INPUT.test(ls.slice(Math.max(0, line - 4), line).join("\n"));
}
function hashCompat(file, findings, lang, lineEdit2, opts = { algo: "SHA-256" }) {
  const content = file.content;
  const code2 = stripComments(content, lang);
  const fns = functionsIn(content, code2, lang);
  const declined = [];
  const generatorLines = /* @__PURE__ */ new Set();
  const pairs = [];
  const byFn = /* @__PURE__ */ new Map();
  for (const f of findings) {
    const fn = enclosing(fns, lineFirst(content, f.line));
    byFn.set(fn, [...byFn.get(fn) ?? [], f]);
  }
  for (const [fn, fs] of byFn) {
    if (fs.every((f) => freshInput(content, f.line))) {
      fs.forEach((f) => generatorLines.add(f.line));
      continue;
    }
    if (!fn) {
      fs.forEach((f) => declined.push({ line: f.line, reason: STORED_DIGEST_REASON }));
      continue;
    }
    const callers = fns.filter((g) => g !== fn && new RegExp(`(^|[^\\w.])${fn.name}\\s*\\(`).test(code2.slice(g.bodyStart, g.end)));
    const body = code2.slice(fn.bodyStart, fn.end);
    const returns = fn.expression ? 1 : (body.match(/\breturn\b/g) ?? []).length;
    const verifiers = callers.filter((g) => sigParam(code2, g, fn, lang) !== null);
    const reason = !callers.length ? STORED_DIGEST_REASON : verifiers.length !== callers.length ? `${fn.name}() is also used outside a verify function in this file, so a versioned output could reach code that does not expect it.` : returns !== 1 ? `${fn.name}() does not have a single return, so the new value cannot be marked with a version prefix.` : !STRINGY.test(fn.expression ? body : body.slice(body.search(/\breturn\b/))) ? `${fn.name}() does not return a string, so the new value cannot carry a version prefix.` : null;
    if (reason) {
      fs.forEach((f) => declined.push({ line: f.line, reason }));
      continue;
    }
    pairs.push({ f: fn, v: verifiers });
  }
  if (!generatorLines.size && !pairs.length) return declined.length ? ok(content, [], [], { declined }) : fail("nothing to change");
  const ls = content.split("\n");
  const editLine = new Set(generatorLines);
  for (const { f } of pairs) for (let l = lineOf(content, f.start); l <= lineOf(content, f.end - 1); l++) editLine.add(l);
  const genChanges = [];
  for (const l of editLine) {
    const next = lineEdit2(ls[l - 1]);
    if (generatorLines.has(l) && next !== ls[l - 1]) genChanges.push({ file: file.path, line: l, before: ls[l - 1].trim(), after: next.trim() });
    ls[l - 1] = next;
  }
  const step1 = ls.join("\n");
  if (generatorLines.size && !genChanges.length && !pairs.length) return fail("no hash call on the flagged lines");
  const code1 = stripComments(step1, lang);
  const fns1 = functionsIn(step1, code1, lang);
  const edits = [];
  const q = opts.q ?? '"';
  const migrations = [];
  for (const { f, v } of pairs) {
    const f1 = fns1.find((x) => x.name === f.name);
    const legacy = legacyName(lang, f.name);
    edits.push({ start: f1.end, end: f1.end, text: legacyCopy(content, f, lang, legacy, `Checks values made before the ${opts.algo} migration. Delete once none remain.`) });
    if (f1.expression) {
      const at = f1.bodyStart + (/^\s*/.exec(step1.slice(f1.bodyStart))?.[0].length ?? 0);
      edits.push({ start: at, end: at, text: `${q}${VERSION_PREFIX}${q} + ` });
    } else {
      const r = /\breturn\s+/.exec(code1.slice(f1.bodyStart, f1.end));
      const at = f1.bodyStart + r.index + r[0].length;
      edits.push({ start: at, end: at, text: `${q}${VERSION_PREFIX}${q} + ` });
    }
    for (const g of v) {
      const g1 = fns1.find((x) => x.name === g.name);
      const sig = sigParam(code1, g1, f1, lang);
      const re = new RegExp(`(^|[^\\w.])(${f.name})\\s*\\(`, "g");
      const scope = code1.slice(g1.bodyStart, g1.end);
      let m;
      while (m = re.exec(scope)) {
        const nameAt = g1.bodyStart + m.index + m[1].length;
        const open2 = code1.indexOf("(", nameAt);
        const close = matchBracket(code1, open2, lang);
        const call = step1.slice(nameAt, close + 1);
        const legacyCall = legacy + call.slice(f.name.length);
        edits.push({ start: nameAt, end: close + 1, text: choose(lang, hasPrefix(lang, sig, q), call, legacyCall) });
      }
    }
    migrations.push({
      subject: `${f.name}()`,
      affected: `Values made by ${f.name}() before this change: cookies, signed links, tokens, stored signatures.`,
      compat: `${f.name}() now returns "${VERSION_PREFIX}" plus the ${opts.algo} value. ${v.map((g) => `${g.name}()`).join(" and ")} check${v.length === 1 ? "s" : ""} ${VERSION_PREFIX} values with the new code and all others with ${legacy}(), an unchanged copy of the old code.`,
      verify: [
        `A value made by the old code still passes ${v.map((g) => `${g.name}()`).join(" / ")}.`,
        `A new value starts with ${VERSION_PREFIX} and passes too.`,
        `Any other code that compares ${f.name}() output must accept the ${VERSION_PREFIX} prefix.`
      ],
      removeLegacyWhen: `When every value made before this deploy has expired or been replaced. Then delete ${legacy}() and the version check.`
    });
  }
  if (genChanges.length) {
    const names = [...new Set([...generatorLines].map((l) => enclosing(fns, lineFirst(content, l))?.name).filter(Boolean))];
    migrations.push({
      subject: names.length ? names.map((n) => `${n}()`).join(", ") : "token generation",
      affected: "None. These hashes make fresh tokens from time or randomness, and tokens are never recomputed.",
      compat: "Not needed. Only tokens created from now on change.",
      verify: ["An existing token still authenticates.", "A new token fits every column, cookie and validator that holds tokens (64 hex characters instead of 32 or 40)."],
      removeLegacyWhen: "Nothing to remove."
    });
  }
  let out = applyEdits(step1, edits);
  if (lang === "go" && pairs.length) out = ensureGoImport(out, "strings");
  const before = fns;
  const after = functionsIn(out, stripComments(out, lang), lang);
  const changes = [...genChanges];
  for (const { f, v } of pairs) {
    const legacy = legacyName(lang, f.name);
    const show = (name, label, isNew = false) => {
      const b = before.find((x) => x.name === name);
      const a = after.find((x) => x.name === name);
      if (!a) return;
      changes.push({ file: file.path, line: lineOf(out, a.start), before: isNew || !b ? "" : withIndent(content, b), after: withIndent(out, a), label });
    };
    show(f.name, `${f.name}() writes the new format`);
    show(legacy, `${legacy}() added: legacy read path`, true);
    for (const g of v) show(g.name, `${g.name}() accepts both formats`);
  }
  const notes = [
    ...generatorLines.size ? [`New tokens are 64 hex characters instead of 32 or 40. Check columns and validators sized for the old length.`] : [],
    ...pairs.length ? [`New values are longer ("${VERSION_PREFIX}" plus 64 hex characters). Check columns, cookies and validators sized for the old length.`] : []
  ];
  return ok(out, changes, notes, { migrations, declined });
}
function sigParam(code2, g, f, lang) {
  const body = code2.slice(g.bodyStart, g.end);
  const m = new RegExp(`(^|[^\\w.])${f.name}\\s*\\(`).exec(body);
  if (!m) return null;
  const open2 = g.bodyStart + m.index + m[0].length - 1;
  const close = matchBracket(code2, open2, lang);
  const args = code2.slice(open2 + 1, close);
  const rest = g.params.filter((p) => p !== "?" && !new RegExp(`\\b${p}\\b`).test(args));
  return rest.length === 1 ? rest[0] : null;
}
function ensureGoImport(content, pkg) {
  if (new RegExp(`^\\s*"${pkg}"\\s*$`, "m").test(content) || new RegExp(`^import\\s+"${pkg}"`, "m").test(content)) return content;
  const block = content.match(/^import\s*\(\n([\s\S]*?)\n\)/m);
  if (block) {
    const groups = block[1].split(/\n\s*\n/);
    const std = groups[0].split("\n").concat(`	"${pkg}"`).sort((a, b) => a.trim().localeCompare(b.trim()));
    groups[0] = std.join("\n");
    return content.replace(block[0], `import (
${groups.join("\n\n")}
)`);
  }
  return content.replace(/^(package\s+\w+\s*\n)/m, `$1
import "${pkg}"
`);
}
function keygenGuard(file, findings, lang) {
  const content = file.content;
  const code2 = stripComments(content, lang);
  const fns = functionsIn(content, code2, lang);
  const declined = [];
  const allowed = [];
  for (const f of findings) {
    const fn = enclosing(fns, lineFirst(content, f.line));
    const scope = fn ? code2.slice(fn.start, fn.end) : code2.split("\n").slice(Math.max(0, f.line - 6), f.line + 6).join("\n");
    if (PERSISTS.test(scope)) {
      declined.push({ line: f.line, reason: "The generated key is written to storage in the same place, so a larger key here would replace the existing key in place. Generate the new key under a new name or key id next to the old one, sign with it, keep verifying with the old key until everything it signed has expired, then retire the old key." });
    } else allowed.push(f);
  }
  return { allowed, declined };
}
function keygenMigration(subject) {
  return {
    subject,
    affected: "Keys already generated, and everything signed or encrypted with them.",
    compat: "Only key generation changes: new keys are 3072-bit. This PR never reads, replaces or deletes an existing key, so old signatures keep verifying.",
    verify: [
      "A signature made with an existing key still verifies with its public key.",
      "A newly generated key reports 3072 bits.",
      "Rotate: add the new key under its own key id, publish both public keys, sign with the new one, keep verifying with the old one."
    ],
    removeLegacyWhen: "Once nothing the old key signed or encrypted is still in use."
  };
}
function cipherMigration(opts) {
  return {
    subject: `${opts.enc}() / ${opts.dec}()`,
    affected: `Every value ${opts.enc}() has already written (${opts.old}), wherever it is stored.`,
    compat: `${opts.enc}() now writes ${opts.format} values that start with ${opts.header}. ${opts.dec}() sends anything without that marker to ${opts.legacy}(), an unchanged copy of the old code, so old values still decrypt and move to the new format on their next write.`,
    verify: [
      `Decrypt a value written before this change: ${opts.dec}() must return the original plaintext.`,
      `Save that record again and check the stored value now starts with ${opts.header}.`,
      `Tamper with one byte of a new value: ${opts.dec}() must throw instead of returning data.`
    ],
    removeLegacyWhen: `When every stored value starts with ${opts.header}. A one-off job that re-saves each value gets there sooner; then delete ${opts.legacy}().`
  };
}
function withKeygenCompat(lang, mod) {
  return (file, findings, facts) => {
    const { allowed, declined } = lang ? keygenGuard(file, findings, lang) : { allowed: findings, declined: [] };
    if (!allowed.length) return ok(file.content, [], [], { declined });
    const r = mod(file, allowed, facts);
    if (!r.ok) return r;
    const fns = lang ? functionsIn(file.content, stripComments(file.content, lang), lang) : [];
    const names = [...new Set(allowed.map((f) => enclosing(fns, lineFirst(file.content, f.line))?.name).filter(Boolean))];
    const subject = names.length ? `RSA keys from ${names.map((n) => `${n}()`).join(", ")}` : `RSA keys generated in ${file.path}`;
    return { ...r, notes: (r.notes ?? []).filter((n) => !/^Only newly generated keys change/.test(n)), migrations: [keygenMigration(subject)], declined };
  };
}
var VERSION_PREFIX, BINARY_HEADER, COMMENT, lineStartOf, indentAt, FRESH_INPUT, STRINGY, STORED_DIGEST_REASON, withIndent, PERSISTS;
var init_compat = __esm({
  "src/engine/fixes/compat.ts"() {
    "use strict";
    init_functions();
    init_source();
    init_types2();
    VERSION_PREFIX = "v2:";
    BINARY_HEADER = "kfv2gcm:";
    COMMENT = { js: "//", python: "#", go: "//", java: "//", csharp: "//" };
    lineStartOf = (content, at) => content.lastIndexOf("\n", at - 1) + 1;
    indentAt = (content, at) => content.slice(lineStartOf(content, at)).match(/^[ \t]*/)[0];
    FRESH_INPUT = /time\.Now|time\.time|time_ns|Date\.now|performance\.now|\brandom|randomBytes|randint|uuid|nanoTime|currentTimeMillis|NewGuid|RandomNumberGenerator|SecureRandom|urandom|secrets\./i;
    STRINGY = /hex|Hex|digest|base64|Base64|ToString|EncodeToString|formatHex|String\(|\.decode\(|str\(/;
    STORED_DIGEST_REASON = "This digest is computed here but compared or looked up somewhere else, so switching algorithms in place would stop existing values from matching. Migrate it in three steps: store the new digest next to the old one on every write, look up by either during the migration, then drop the old one once every row has both.";
    withIndent = (content, f) => indentAt(content, f.start) + content.slice(f.start, f.end);
    PERSISTS = /writeFile|fs\.write|createWriteStream|os\.WriteFile|ioutil\.WriteFile|os\.Create|\bopen\([^)]*['"][wa]b?['"]|write_bytes|write_text|Files\.write|FileOutputStream|File\.WriteAll|PutObject|put_object|\.save\(|\.store\(|setex\(|\.set\(/;
  }
});

// src/engine/fixes/csharp.ts
function hashUpgrade(file, findings) {
  const edit = (t) => t.replace(/\bnew\s+(?:MD5CryptoServiceProvider|MD5Cng|SHA1CryptoServiceProvider|SHA1Managed|SHA1Cng)\s*\(\s*\)/g, "SHA256.Create()").replace(/\bHMAC(?:MD5|SHA1)\b/g, "HMACSHA256").replace(/\b(?:MD5|SHA1)\b(?=\s*\.\s*(?:Create|HashData|HashDataAsync|HashSizeInBytes|HashSizeInBits)\b)/g, "SHA256").replace(/\b(?:MD5|SHA1)\b(?=\s+\w+\s*=)/g, "SHA256");
  return hashCompat(file, findings, "csharp", edit, { algo: "SHA-256" });
}
function tlsProtocols(file, findings) {
  let content = file.content;
  const changes = [];
  const targets = new Set(lines2(findings));
  const code2 = stripComments(content, "csharp");
  for (const m of [...all(PROTOCOL_CHAIN, code2)].reverse()) {
    const line = lineOf(code2, m.index);
    if (!targets.has(line)) continue;
    const type = m[1];
    const members = [...m[0].matchAll(/\.(\w+)/g)].map((x) => x[1]);
    const kept = members.filter((x) => !["Ssl2", "Ssl3", "Tls", "Tls11", "Default"].includes(x));
    if (kept.length === members.length) continue;
    const next = (kept.length ? kept : ["Tls12", "Tls13"]).map((x) => `${type}.${x}`).join(" | ");
    content = content.slice(0, m.index) + next + content.slice(m.index + m[0].length);
    changes.unshift({ file: file.path, line, before: m[0].replace(/\s+/g, " "), after: next });
  }
  return changes.length ? ok(content, changes, ["Peers limited to TLS 1.0 or 1.1 can no longer connect. SslProtocols.Tls13 needs .NET Core 3.0+ on an OS with TLS 1.3 (Windows 11 / Server 2022, or OpenSSL 1.1.1+)."]) : fail("no weak SslProtocols or SecurityProtocolType on the flagged lines");
}
function rsaKeySize(file, findings) {
  const r = editLines(
    file,
    lines2(findings),
    (t) => t.replace(/(\b(?:RSA\.Create|new\s+RSACryptoServiceProvider)\s*\(\s*|\bKeySize\s*=\s*)(\d+)/, (m, a, n) => Number(n) < 2048 ? `${a}3072` : m)
  );
  return r.changes.length ? ok(r.content, r.changes, ["Only newly generated keys change. Rotate keys already issued at the old size."]) : fail("RSA key size not on the flagged lines");
}
function statements(body) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if ("({[".includes(ch)) depth++;
    else if (")}]".includes(ch)) depth--;
    else if (ch === ";" && depth === 0) {
      out.push(body.slice(start, i).trim());
      start = i + 1;
    }
  }
  if (body.slice(start).trim()) out.push(body.slice(start).trim());
  return out;
}
function cipherToGcm(file, findings, facts) {
  const dotnet = nearest(facts.dotnetByDir, file.path);
  if (dotnet == null) return fail("no .csproj TargetFramework found, so AesGcm support (.NET 6+) could not be confirmed");
  if (dotnet < 6) return fail(`the project targets .NET ${dotnet || "Framework / netstandard"}, and AesGcm with RandomNumberGenerator.GetBytes needs .NET 6+`);
  const content = file.content;
  const code2 = stripComments(content, "csharp");
  const targets = lines2(findings);
  const rewrites = [];
  for (const m of all(METHOD, code2)) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "csharp");
    if (close < 0) continue;
    const first = lineOf(code2, open2);
    const last = lineOf(code2, close);
    if (!targets.some((l) => l >= first && l <= last)) continue;
    const param = m[2];
    const body = code2.slice(open2 + 1, close);
    if (LOCALS.some((l) => new RegExp(`\\b${l}\\b`).test(body) || l === param)) return fail(`${m[1]} already uses a name the rewrite needs`);
    let key = null;
    let aesVar = null;
    let direction = null;
    let transformVar = null;
    let returned = false;
    for (const st of statements(body)) {
      let x;
      if ((x = st.match(/^(?:using\s+)?(?:var|Aes|AesManaged|SymmetricAlgorithm|AesCryptoServiceProvider|RijndaelManaged)\s+(\w+)\s*=\s*([\s\S]+)$/)) && AES_NEW.test(x[2].trim())) {
        aesVar = x[1];
        const init = x[2].match(/\{([^{}]*)\}/)?.[1] ?? "";
        for (const prop of init.split(",").map((p) => p.trim()).filter(Boolean)) {
          const pm = prop.match(/^(\w+)\s*=\s*([\s\S]+)$/);
          if (!pm) return fail(`unexpected initializer in ${m[1]}`);
          if (pm[1] === "Key") key = pm[2].trim();
          else if (!["Mode", "Padding", "KeySize", "BlockSize"].includes(pm[1])) return fail(`${m[1]} sets ${pm[1]}, which the rewrite would drop`);
        }
      } else if (aesVar && (x = st.match(new RegExp(`^${aesVar}\\.(Key|Mode|Padding|KeySize|BlockSize)\\s*=\\s*([\\s\\S]+)$`)))) {
        if (x[1] === "Key") key = x[2].trim();
      } else if (aesVar && (x = st.match(new RegExp(`^(?:using\\s+)?(?:var|ICryptoTransform)\\s+(\\w+)\\s*=\\s*${aesVar}\\.Create(Encryptor|Decryptor)\\s*\\(\\s*\\)$`)))) {
        transformVar = x[1];
        direction = x[2] === "Encryptor" ? "Encrypt" : "Decrypt";
      } else if (transformVar && new RegExp(`^return\\s+${transformVar}\\.TransformFinalBlock\\s*\\(\\s*${param}\\s*,\\s*0\\s*,\\s*${param}\\.Length\\s*\\)$`).test(st)) {
        returned = true;
      } else {
        return fail(`${m[1]} has a statement the rewrite does not understand`);
      }
    }
    if (!key || !direction || !returned || !/CipherMode\.ECB/.test(body)) return fail(`${m[1]} does not have the plain ECB encrypt or decrypt shape`);
    if (new RegExp(`\\b${aesVar}\\b`).test(key)) return fail(`${m[1]} derives the key from the cipher object`);
    const headerLine = content.slice(content.lastIndexOf("\n", m.index) + 1);
    const outer = indentOf(headerLine);
    const firstStmt = content.slice(open2 + 1, close).split("\n").find((l) => l.trim());
    const ind = firstStmt ? indentOf(firstStmt) : `${outer}    `;
    const gcmNew = dotnet >= 8 ? `new AesGcm(${key}, 16)` : `new AesGcm(${key})`;
    const legacy = legacyName("csharp", m[1]);
    const bodyLines = direction === "Encrypt" ? [
      `var gcmNonce = RandomNumberGenerator.GetBytes(12);`,
      `var gcmTag = new byte[16];`,
      `var gcmCiphertext = new byte[${param}.Length];`,
      `using var gcm = ${gcmNew};`,
      `gcm.Encrypt(gcmNonce, ${param}, gcmCiphertext, gcmTag);`,
      `var gcmOutput = new byte[8 + gcmNonce.Length + gcmCiphertext.Length + gcmTag.Length];`,
      `${HEADER_BYTES}.CopyTo(gcmOutput, 0);`,
      `gcmNonce.CopyTo(gcmOutput, 8);`,
      `gcmCiphertext.CopyTo(gcmOutput, 8 + gcmNonce.Length);`,
      `gcmTag.CopyTo(gcmOutput, 8 + gcmNonce.Length + gcmCiphertext.Length);`,
      `return gcmOutput;`
    ] : [
      `if (${param}.Length < 36 || !${param}.AsSpan(0, 8).SequenceEqual(${HEADER_BYTES})) return ${legacy}(${param});`,
      `var gcmNonce = ${param}.AsSpan(8, 12);`,
      `var gcmTag = ${param}.AsSpan(${param}.Length - 16);`,
      `var gcmCiphertext = ${param}.AsSpan(20, ${param}.Length - 36);`,
      `var gcmPlaintext = new byte[gcmCiphertext.Length];`,
      `using var gcm = ${gcmNew};`,
      `gcm.Decrypt(gcmNonce, gcmCiphertext, gcmTag, gcmPlaintext);`,
      `return gcmPlaintext;`
    ];
    const text = `
${bodyLines.map((l) => ind + l).join("\n")}
${outer}`;
    const strip = (s) => s.split("\n").map((l) => l.slice(outer.length)).join("\n").trim();
    rewrites.push({
      start: open2 + 1,
      end: close,
      text,
      direction,
      change: { file: file.path, line: lineOf(content, m.index), before: strip(content.slice(content.lastIndexOf("\n", m.index) + 1, close + 1)), after: strip(`${headerLine.slice(0, open2 - (content.lastIndexOf("\n", m.index) + 1) + 1)}${text}}`), label: `${m[1]}() ${direction === "Encrypt" ? "writes the new format" : "reads both formats"}` },
      legacy: direction === "Decrypt" ? (() => {
        const start = m.index + (/^\s*/.exec(code2.slice(m.index))?.[0].length ?? 0);
        const fn = { name: m[1], start, end: close + 1, bodyStart: open2 + 1, header: content.slice(start, open2 + 1), params: [param], expression: false };
        return { at: close + 1, text: legacyCopy(content, fn, "csharp", legacy, "Decrypts values written before the AES-GCM migration. Delete once none remain."), name: legacy, method: m[1] };
      })() : void 0
    });
  }
  const covered = (l) => rewrites.some((r) => l >= lineOf(content, r.start) && l <= lineOf(content, r.end));
  if (!targets.every(covered)) return fail("not every ECB use in this file is inside a plain byte[] Encrypt/Decrypt(byte[]) helper");
  const dirs = new Set(rewrites.map((r) => r.direction));
  if (!(dirs.has("Encrypt") && dirs.has("Decrypt"))) return fail("encrypt and decrypt are not both in this file, so changing the format here would break the other side");
  let next = content;
  for (const r of [...rewrites].sort((a, b) => b.start - a.start)) {
    if (r.legacy) next = next.slice(0, r.legacy.at) + r.legacy.text + next.slice(r.legacy.at);
    next = next.slice(0, r.start) + r.text + next.slice(r.end);
  }
  if (!/^\s*using\s+System\.Security\.Cryptography\s*;/m.test(next)) {
    const usings = [...next.matchAll(/^\s*(?:global\s+)?using\s+[\w.]+\s*;[ \t]*$/gm)];
    const at = usings.length ? usings[usings.length - 1].index + usings[usings.length - 1][0].length : 0;
    next = `${next.slice(0, at)}${at ? "\n" : ""}using System.Security.Cryptography;${at ? "" : "\n"}${next.slice(at)}`;
  }
  const legacyChanges = rewrites.flatMap((r) => {
    if (!r.legacy) return [];
    const at = next.indexOf(r.legacy.text.trimStart());
    const text = r.legacy.text.replace(/^\n+/, "");
    return [{ file: file.path, line: lineOf(next, at), before: "", after: text.split("\n").map((l) => l.replace(/^ {4}/, "")).join("\n").trim(), label: `${r.legacy.name}() added: legacy read path` }];
  });
  const enc = rewrites.find((r) => r.direction === "Encrypt");
  const encName = enc.change.label.split("(")[0];
  const migrations = rewrites.filter((r) => r.legacy).map((r) => cipherMigration({ enc: encName, dec: r.legacy.method, legacy: r.legacy.name, old: "AES-ECB byte arrays", format: "AesGcm", header: `the 8-byte "${BINARY_HEADER}" header` }));
  return ok(next, [...rewrites.map((r) => r.change), ...legacyChanges].sort((a, b) => a.line - b.line), [`The key is unchanged. AesGcm accepts the same 128, 192 or 256-bit AES key.${dotnet >= 8 ? "" : " On .NET 6 and 7 the AesGcm(key) constructor is used; it is marked obsolete from .NET 8."}`], { migrations });
}
var lines2, METHOD, AES_NEW, LOCALS, HEADER_BYTES;
var init_csharp2 = __esm({
  "src/engine/fixes/csharp.ts"() {
    "use strict";
    init_compat();
    init_facts();
    init_csharp();
    init_util();
    init_source();
    init_types2();
    lines2 = (fs) => fs.map((f) => f.line);
    METHOD = /(?:\b(?:public|private|internal|protected|static|sealed)\s+)*byte\s*\[\s*\]\s+(\w+)\s*\(\s*byte\s*\[\s*\]\s+(\w+)\s*\)\s*\{/;
    AES_NEW = /^(?:new\s+(?:AesManaged|AesCryptoServiceProvider|RijndaelManaged)\s*(?:\(\s*\))?\s*(?:\{[^{}]*\})?|Aes\.Create\s*\(\s*\))$/;
    LOCALS = ["gcm", "gcmNonce", "gcmTag", "gcmCiphertext", "gcmPlaintext", "gcmOutput"];
    HEADER_BYTES = `new byte[] { ${[...BINARY_HEADER].map((c) => `0x${c.charCodeAt(0).toString(16).toUpperCase()}`).join(", ")} }`;
  }
});

// src/engine/fixes/go.ts
function fixImports(content, add, remove) {
  const block = content.match(/^import\s*\(\n([\s\S]*?)\n\)/m);
  const single = content.match(/^import\s+"([^"]+)"\s*$/m);
  let specs;
  if (block) specs = block[1].split("\n");
  else if (single) specs = [`	"${single[1]}"`];
  else specs = [];
  specs = specs.filter((s) => !remove.some((r) => new RegExp(`^\\s*"${r}"\\s*$`).test(s)));
  const firstGap = specs.findIndex((s) => s.trim() === "");
  for (const a of add) if (!specs.some((s) => new RegExp(`(^|\\s)"${a}"\\s*$`).test(s))) specs.splice(firstGap < 0 ? specs.length : firstGap, 0, `	"${a}"`);
  const groups = [[]];
  for (const s of specs) {
    if (s.trim() === "") groups.push([]);
    else groups[groups.length - 1].push(s);
  }
  const sorted = groups.filter((g) => g.some((s) => s.trim())).map((g) => g.filter((s) => s.trim()).sort((x, y) => x.trim().replace(/^\w+\s+/, "").localeCompare(y.trim().replace(/^\w+\s+/, ""))).join("\n")).join("\n\n");
  const rendered = `import (
${sorted}
)`;
  if (block) return content.replace(block[0], rendered);
  if (single) return content.replace(single[0], rendered);
  return content.replace(/^(package\s+\w+\s*\n)/m, `$1
${rendered}
`);
}
function hashUpgrade2(file, findings) {
  const edit = (t) => t.replace(/\b(md5|sha1)\.Sum\(/g, "sha256.Sum256(").replace(/\b(md5|sha1)\.New\b/g, "sha256.New").replace(/\b(md5|sha1)\.Size\b/g, "sha256.Size");
  const r = hashCompat(file, findings, "go", edit, { algo: "SHA-256" });
  if (!r.ok) return r;
  const code2 = stripComments(r.content, "go");
  const remove = ["md5", "sha1"].filter((p) => !new RegExp(`\\b${p}\\.`).test(code2)).map((p) => `crypto/${p}`);
  return { ...r, content: fixImports(r.content, ["crypto/sha256"], remove), notes: [...r.notes ?? [], "sha256.Sum256 returns a [32]byte where md5.Sum returned [16]byte and sha1.Sum [20]byte. Code that compares digests by length needs a check."] };
}
function tlsMinVersion(file, findings) {
  const r = editLines(file, lines3(findings), (t) => t.replace(/\bMinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b/, "MinVersion: tls.VersionTLS12"));
  return r.changes.length ? ok(r.content, r.changes, ["Clients limited to TLS 1.0 or 1.1 can no longer connect."]) : fail("no MinVersion on the flagged lines");
}
function rewriteLiteral(file, findings, field, fn) {
  let content = file.content;
  const changes = [];
  const targets = new Set(lines3(findings));
  const code2 = stripComments(content, "go");
  const hits = [...all(field, code2)].reverse();
  for (const m of hits) {
    const line = code2.slice(0, m.index).split("\n").length;
    if (!targets.has(line)) continue;
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "go");
    if (close < 0) return null;
    const items = splitArgs(code2, open2, close, "go").map(([a, b]) => content.slice(a, b).trim()).filter(Boolean);
    const next = fn(items);
    if (!next) return null;
    const inner = content.slice(open2 + 1, close);
    const multiline = inner.includes("\n");
    const lineIndent = indentOf(content.slice(content.lastIndexOf("\n", m.index) + 1));
    const body = multiline ? `
${next.map((i) => `${lineIndent}	${i},`).join("\n")}
${lineIndent}` : next.join(", ");
    const before = content.slice(m.index, close + 1);
    content = content.slice(0, open2 + 1) + body + content.slice(close);
    changes.unshift({ file: file.path, line, before: before.replace(/\s+/g, " "), after: `${m[0]}${body}}`.replace(/\s+/g, " ") });
  }
  return { content, changes };
}
function tlsCiphers(file, findings) {
  const r = rewriteLiteral(file, findings, /\bCipherSuites\s*:\s*\[\]uint16\s*\{/, (items) => {
    const kept = items.filter((i) => !/_RC4_|_3DES_|_DES_|_NULL_|_EXPORT_/.test(i));
    return kept.length ? kept : GCM_SUITES;
  });
  return r && r.changes.length ? ok(r.content, r.changes) : fail("CipherSuites literal not found");
}
function tlsHybridPq(file, findings, facts) {
  const minor = nearest(facts.goMinorByDir, file.path);
  if (minor != null && minor >= 24) {
    const r = rewriteLiteral(file, findings, /\bCurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{/, (items) => ["tls.X25519MLKEM768", ...items.filter((i) => i !== "tls.X25519MLKEM768")]);
    return r && r.changes.length ? ok(r.content, r.changes, [`go.mod declares go 1.${minor}, which supports tls.X25519MLKEM768. It is listed first; the existing curves stay as fallbacks for older clients.`]) : fail("CurvePreferences literal not found");
  }
  let content = file.content;
  const changes = [];
  const code2 = stripComments(content, "go");
  for (const m of [...all(/^[ \t]*CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{/m, code2)].reverse()) {
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "go");
    if (close < 0) continue;
    let end = close + 1;
    if (content[end] === ",") end++;
    const nl = content.indexOf("\n", end);
    if (content.slice(end, nl === -1 ? content.length : nl).trim()) return fail("CurvePreferences shares a line with other fields");
    end = nl === -1 ? content.length : nl + 1;
    const before = content.slice(m.index, end);
    content = content.slice(0, m.index) + content.slice(end);
    changes.unshift({ file: file.path, line: code2.slice(0, m.index).split("\n").length, before: before.trim().replace(/\s+/g, " "), after: "(removed: Go's default curve preferences apply)" });
  }
  return changes.length ? ok(content, changes, ["Go's defaults include X25519MLKEM768 from Go 1.24. Upgrading the toolchain then turns hybrid key exchange on with no further change."]) : fail("CurvePreferences not found");
}
function rsaKeySize2(file, findings) {
  const r = editLines(file, lines3(findings), (t) => t.replace(/(\brsa\.GenerateKey\s*\([^,]+,\s*)(\d+)(\s*\))/, (m, a, n, b) => Number(n) < 2048 ? `${a}3072${b}` : m));
  return r.changes.length ? ok(r.content, r.changes, ["Only newly generated keys change. Rotate keys already issued at the old size."]) : fail("rsa.GenerateKey not on the flagged lines");
}
function jwtPin(file, findings) {
  let content = file.content;
  const changes = [];
  const targets = new Map(findings.map((f) => [f.line, String(f.data?.alg ?? "")]));
  const code2 = stripComments(content, "go");
  for (const m of [...all(/\bjwt\.(?:Parse|ParseWithClaims)\s*\(/, code2)].reverse()) {
    const line = code2.slice(0, m.index).split("\n").length;
    const alg = targets.get(line);
    if (!alg) continue;
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "go");
    const args = splitArgs(code2, open2, close, "go");
    if (!args.length) continue;
    const lastEnd = args[args.length - 1][1];
    const trimmedEnd = lastEnd - (content.slice(0, lastEnd).length - content.slice(0, lastEnd).trimEnd().length);
    const before = content.slice(m.index, close + 1);
    content = content.slice(0, trimmedEnd) + `, jwt.WithValidMethods([]string{"${alg}"})` + content.slice(trimmedEnd);
    changes.unshift({ file: file.path, line, before: `${before.split("\n")[0].trim()} ...`, after: `... jwt.WithValidMethods([]string{"${alg}"}))` });
  }
  return changes.length ? ok(content, changes, ["Tokens signed with any other algorithm are now rejected."]) : fail("no jwt.Parse call to change");
}
var lines3, GCM_SUITES;
var init_go2 = __esm({
  "src/engine/fixes/go.ts"() {
    "use strict";
    init_compat();
    init_facts();
    init_util();
    init_source();
    init_types2();
    lines3 = (fs) => fs.map((f) => f.line);
    GCM_SUITES = ["tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"];
  }
});

// src/engine/fixes/js-cipher.ts
function cipherCall(n) {
  if (n?.type !== "CallExpression" || n.callee.type !== "MemberExpression" || n.callee.object.type !== "Identifier") return null;
  const prop = n.callee.property;
  const m = prop?.type === "Identifier" ? prop.name.match(CREATE) : null;
  if (!m) return null;
  return { ns: n.callee.object.name, dir: m[1] === "Decipher" ? "dec" : "enc", args: n.arguments };
}
function methodCall(n, obj, method) {
  if (n?.type !== "CallExpression" || n.callee.type !== "MemberExpression") return null;
  if (n.callee.object.type !== "Identifier" || n.callee.object.name !== obj) return null;
  if (n.callee.property.type !== "Identifier" || n.callee.property.name !== method) return null;
  return n.arguments;
}
function bufferConcat(n) {
  if (n?.type !== "CallExpression" || n.callee.type !== "MemberExpression") return null;
  if (n.callee.object.name !== "Buffer" || n.callee.property.name !== "concat") return null;
  const arr = n.arguments[0];
  return arr?.type === "ArrayExpression" ? arr.elements : null;
}
function matchHelper(fn, content) {
  const body = fn.body.body;
  const idx = body.findIndex((s) => s.type === "VariableDeclaration" && s.declarations.length === 1 && cipherCall(s.declarations[0].init));
  if (idx < 0) return null;
  const decl = body[idx].declarations[0];
  if (decl.id.type !== "Identifier") return null;
  const c = cipherCall(decl.init);
  const name = decl.id.name;
  if (c.args.length < 2) return null;
  const key = src(content, c.args[1]);
  const pre = body.slice(0, idx);
  const callIds = identifiers(decl.init);
  for (const s of pre) {
    if (s.type !== "VariableDeclaration") return null;
    for (const d of s.declarations) if (d.id.type !== "Identifier" || !callIds.has(d.id.name)) return null;
  }
  const rest = body.slice(idx + 1);
  const start = (pre[0] ?? body[idx]).start;
  const done = (input, inEnc, outEnc, last) => {
    if (inEnc === null || outEnc === null) return null;
    const strIo = inEnc !== void 0 || outEnc !== void 0;
    if (strIo && (inEnc === void 0 || outEnc === void 0)) return null;
    return {
      fn,
      dir: c.dir,
      ns: c.ns,
      key,
      input: src(content, input),
      plainEnc: strIo ? c.dir === "enc" ? inEnc : outEnc : null,
      cipherEnc: strIo ? c.dir === "enc" ? outEnc : inEnc : null,
      start,
      end: last.end,
      freed: /* @__PURE__ */ new Set([name, ...pre.flatMap((p) => p.declarations.map((d) => d.id.name)), ...rest.filter((r) => r.type === "VariableDeclaration").flatMap((r) => r.declarations.map((d) => d.id.name))]),
      keep: /* @__PURE__ */ new Set([...identifiers(c.args[1]), ...identifiers(input)]),
      alg: lit(c.args[0]) ?? src(content, c.args[0]),
      passwordBased: !decl.init.callee.property.name.endsWith("iv")
    };
  };
  if (rest.length === 3 && rest[0].type === "VariableDeclaration" && rest[0].declarations.length === 1) {
    const d = rest[0].declarations[0];
    const upd = methodCall(d.init, name, "update");
    const e = d.id.name;
    const fin = rest[1].type === "ExpressionStatement" && rest[1].expression.type === "AssignmentExpression" && rest[1].expression.operator === "+=" && rest[1].expression.left.name === e ? methodCall(rest[1].expression.right, name, "final") : null;
    const ret = rest[2].type === "ReturnStatement" && rest[2].argument?.type === "Identifier" && rest[2].argument.name === e;
    if (upd && fin && ret && upd.length === 3 && fin.length === 1 && lit(upd[2]) === lit(fin[0])) return done(upd[0], lit(upd[1]), lit(upd[2]), rest[2]);
  }
  if (rest.length === 1 && rest[0].type === "ReturnStatement") {
    const arg = rest[0].argument;
    if (arg?.type === "BinaryExpression" && arg.operator === "+") {
      const upd = methodCall(arg.left, name, "update");
      const fin = methodCall(arg.right, name, "final");
      if (upd && fin && upd.length === 3 && fin.length === 1 && lit(upd[2]) === lit(fin[0])) return done(upd[0], lit(upd[1]), lit(upd[2]), rest[0]);
    }
    const parts = bufferConcat(arg);
    if (parts?.length === 2) {
      const upd = methodCall(parts[0], name, "update");
      const fin = methodCall(parts[1], name, "final");
      if (upd?.length === 1 && fin?.length === 0) return done(upd[0], void 0, void 0, rest[0]);
    }
  }
  return null;
}
function render(h, content, indent, compat) {
  const q = quoteOf(content);
  const s = semiOf(content);
  const S = (v) => `${q}${v}${q}`;
  const taken = identifiers(h.fn);
  for (const n of h.freed) if (!h.keep.has(n)) taken.delete(n);
  const ns = h.ns;
  const keyName = fresh("gcmKey", taken);
  const keyLine = `const ${keyName} = Buffer.from(${ns}.hkdfSync(${S("sha256")}, ${h.key}, Buffer.alloc(0), ${S(HKDF_INFO)}, 32))${s}`;
  if (h.dir === "enc") {
    const iv = fresh("iv", taken);
    const cipher = fresh("cipher", taken);
    const ct = fresh("ciphertext", taken);
    const update = h.plainEnc ? `${cipher}.update(${h.input}, ${S(h.plainEnc)})` : `${cipher}.update(${h.input})`;
    const out = h.cipherEnc ? `${S(VERSION_PREFIX)} + Buffer.concat([${iv}, ${cipher}.getAuthTag(), ${ct}]).toString(${S(h.cipherEnc)})` : `Buffer.concat([Buffer.from(${S(BINARY_HEADER)}), ${iv}, ${cipher}.getAuthTag(), ${ct}])`;
    return [
      `const ${iv} = ${ns}.randomBytes(12)${s}`,
      keyLine,
      `const ${cipher} = ${ns}.createCipheriv(${S("aes-256-gcm")}, ${keyName}, ${iv})${s}`,
      `const ${ct} = Buffer.concat([${update}, ${cipher}.final()])${s}`,
      `return ${out}${s}`
    ].join(`
${indent}`);
  }
  const data = fresh("data", taken);
  const decipher = fresh("decipher", taken);
  const P = compat.param;
  const check2 = h.cipherEnc ? `if (!String(${P}).startsWith(${S(VERSION_PREFIX)})) return ${compat.legacyCall}${s}` : `if (!(Buffer.isBuffer(${P}) && ${P}.length >= 36 && ${P}.subarray(0, 8).equals(Buffer.from(${S(BINARY_HEADER)})))) return ${compat.legacyCall}${s}`;
  const input = h.cipherEnc ? `Buffer.from(${P}.slice(${VERSION_PREFIX.length}), ${S(h.cipherEnc)})` : `${P}.subarray(8)`;
  return [
    check2,
    `const ${data} = ${input}${s}`,
    keyLine,
    `const ${decipher} = ${ns}.createDecipheriv(${S("aes-256-gcm")}, ${keyName}, ${data}.subarray(0, 12))${s}`,
    `${decipher}.setAuthTag(${data}.subarray(12, 28))${s}`,
    `return Buffer.concat([${decipher}.update(${data}.subarray(28)), ${decipher}.final()])${h.plainEnc ? `.toString(${S(h.plainEnc)})` : ""}${s}`
  ].join(`
${indent}`);
}
function cipherToGcm2(file, _findings) {
  let ast;
  try {
    ast = parseJs(file.path, file.content);
  } catch (e) {
    return fail(`could not parse: ${e.message}`);
  }
  const content = file.content;
  const helpers = [];
  const covered = /* @__PURE__ */ new Set();
  walk(ast, (n) => {
    if (!isFunction(n)) return;
    const h = matchHelper(n, content);
    if (h) {
      helpers.push(h);
      walk(n, (c) => {
        if (cipherCall(c)) covered.add(c);
      });
      return false;
    }
  });
  let stray = 0;
  walk(ast, (n) => {
    if (cipherCall(n) && !covered.has(n)) stray++;
  });
  if (stray) return fail(`${stray} cipher call(s) are outside a recognised encrypt/decrypt helper`);
  if (!helpers.some((h) => h.dir === "enc") || !helpers.some((h) => h.dir === "dec")) return fail("encrypt and decrypt helpers are not both in this file");
  const encs = new Set(helpers.map((h) => `${h.plainEnc}|${h.cipherEnc}`));
  if (encs.size > 1) return fail("encrypt and decrypt helpers use different encodings");
  const q = quoteOf(content);
  const semi = semiOf(content);
  const taken = /* @__PURE__ */ new Set();
  walk(ast, (n) => {
    if (n.type === "Identifier") taken.add(n.name);
  });
  const fnOf = (h) => h.fn.type === "FunctionDeclaration" && h.fn.id && h.fn.params.every((p) => p.type === "Identifier") ? { name: h.fn.id.name, start: h.fn.start, end: h.fn.end, bodyStart: h.fn.body.start + 1, header: content.slice(h.fn.start, h.fn.body.start + 1), params: h.fn.params.map((p) => p.name), expression: false } : null;
  const decs = helpers.filter((h) => h.dir === "dec");
  for (const h of decs) {
    const fn = fnOf(h);
    if (!fn) return fail("a decrypt helper is not a plain named function, so a legacy read path cannot be added next to it");
    if (!fn.params.includes(h.input)) return fail(`${fn.name}() does not decrypt one of its own parameters, so it cannot check the version first`);
  }
  const ns = helpers[0].ns;
  const kdf = decs.some((h) => h.passwordBased) ? fresh("legacyKeyAndIv", taken) : null;
  const edits = [];
  const migrations = [];
  const changes = [];
  for (const h of helpers) {
    const indent = indentAt(content, h.start);
    if (h.dir === "enc") {
      edits.push({ start: h.start, end: h.end, text: render(h, content, indent, { legacyCall: "", param: "" }) });
      continue;
    }
    const fn = fnOf(h);
    const legacy = legacyName("js", fn.name);
    taken.add(legacy);
    const legacyCall = `${legacy}(${fn.params.join(", ")})`;
    edits.push({ start: h.start, end: h.end, text: render(h, content, indent, { legacyCall, param: h.input }) });
    let copy = legacyCopy(content, fn, "js", legacy, "Decrypts values written before the AES-GCM migration. Delete once none remain.");
    if (h.passwordBased) {
      copy = copy.replace(/(\w+)\.createDecipher\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)/, (_m, n, alg, pass) => `${n}.createDecipheriv(${alg}, ...${kdf}(${alg}, ${pass}))`);
    }
    edits.push({ start: fn.end, end: fn.end, text: copy });
  }
  if (kdf) {
    const lastDec = Math.max(...decs.map((h) => h.fn.end));
    const S = (v) => `${q}${v}${q}`;
    const helper = [
      ``,
      ``,
      `// keytate-fix:legacy-read Re-creates the key and IV that crypto.createCipher derived (EVP_BytesToKey: MD5, one round, no salt), so values it wrote stay readable on Node 22+, where createDecipher no longer exists. Delete with the legacy decrypt function.`,
      `function ${kdf}(algorithm, password) {`,
      `  const { keyLength, ivLength = 0 } = ${ns}.getCipherInfo(algorithm)${semi}`,
      `  const pass = Buffer.from(password)${semi}`,
      `  let out = Buffer.alloc(0)${semi}`,
      `  let block = Buffer.alloc(0)${semi}`,
      `  while (out.length < keyLength + ivLength) {`,
      `    block = ${ns}.createHash(${S("md5")}).update(Buffer.concat([block, pass])).digest()${semi}`,
      `    out = Buffer.concat([out, block])${semi}`,
      `  }`,
      `  return [out.subarray(0, keyLength), ivLength ? out.subarray(keyLength, keyLength + ivLength) : null]${semi}`,
      `}`
    ].join("\n");
    edits.push({ start: lastDec, end: lastDec, text: helper });
  }
  const sorted = [...edits].sort((a, b) => b.start - a.start || b.end - b.start - (a.end - a.start));
  let out = content;
  for (const e of sorted) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  const after = parseJs(file.path, out);
  const named = /* @__PURE__ */ new Map();
  walk(after, (n) => {
    if (n.type === "FunctionDeclaration" && n.id) named.set(n.id.name, n);
  });
  const lineOfAt = (t, at) => t.slice(0, at).split("\n").length;
  for (const h of helpers) {
    const name = h.fn.id?.name;
    const a = name ? named.get(name) : null;
    if (!a) continue;
    changes.push({ file: file.path, line: lineOfAt(out, a.start), before: indentAt(content, h.fn.start) + content.slice(h.fn.start, h.fn.end), after: indentAt(out, a.start) + out.slice(a.start, a.end), label: `${name}() ${h.dir === "enc" ? "writes the new format" : "reads both formats"}` });
  }
  for (const h of decs) {
    const legacy = legacyName("js", h.fn.id.name);
    const a = named.get(legacy);
    if (a) changes.push({ file: file.path, line: lineOfAt(out, a.start), before: "", after: out.slice(a.start, a.end), label: `${legacy}() added: legacy read path` });
  }
  if (kdf && named.get(kdf)) {
    const a = named.get(kdf);
    changes.push({ file: file.path, line: lineOfAt(out, a.start), before: "", after: out.slice(a.start, a.end), label: `${kdf}() added: legacy key derivation` });
  }
  const enc = helpers.find((h) => h.dir === "enc");
  for (const h of decs) {
    migrations.push(
      cipherMigration({
        enc: enc.fn.id?.name ?? "encrypt",
        dec: h.fn.id.name,
        legacy: legacyName("js", h.fn.id.name),
        old: `${h.passwordBased ? "crypto.createCipher" : "crypto.createCipheriv"} with ${h.alg}${h.cipherEnc ? `, ${h.cipherEnc} strings` : ", Buffers"}`,
        format: "AES-256-GCM",
        header: h.cipherEnc ? `"${VERSION_PREFIX}"` : `the 8-byte "${BINARY_HEADER}" header`
      })
    );
  }
  return ok(
    out,
    changes.sort((a, b) => a.line - b.line),
    ["The AES-256 key is derived from the existing key material with HKDF-SHA256, so no new secret is needed. If that material is a human-chosen password rather than a random secret, replace it with 32 random bytes in a follow-up, after the legacy path is gone."],
    { migrations }
  );
}
var CREATE, HKDF_INFO, lit;
var init_js_cipher = __esm({
  "src/engine/fixes/js-cipher.ts"() {
    "use strict";
    init_compat();
    init_js_ast();
    init_types2();
    CREATE = /^create(Cipher|Decipher)(iv)?$/;
    HKDF_INFO = "keytate-fix aes-256-gcm";
    lit = (n) => n == null ? void 0 : n.type === "StringLiteral" ? n.value : null;
  }
});

// src/engine/fixes/java.ts
function addJavaImports(content, imports) {
  const missing = imports.filter((imp) => {
    const pkg2 = imp.slice(0, imp.lastIndexOf("."));
    return !new RegExp(`^\\s*import\\s+(${imp.replace(/\./g, "\\.")}|${pkg2.replace(/\./g, "\\.")}\\.\\*)\\s*;`, "m").test(content);
  });
  if (!missing.length) return content;
  const block = missing.map((i) => `import ${i};`).join("\n");
  const all2 = [...content.matchAll(/^\s*import\s+[\w.*]+\s*;[ \t]*$/gm)];
  if (all2.length) {
    const last = all2[all2.length - 1];
    const at = last.index + last[0].length;
    return `${content.slice(0, at)}
${block}${content.slice(at)}`;
  }
  const pkg = content.match(/^\s*package\s+[\w.]+\s*;[ \t]*$/m);
  if (pkg) {
    const at = pkg.index + pkg[0].length;
    return `${content.slice(0, at)}

${block}${content.slice(at)}`;
  }
  return `${block}

${content}`;
}
function hashUpgrade3(file, findings) {
  const edit = (t) => t.replace(/(\bMessageDigest\.getInstance\s*\(\s*)"(?:MD5|MD2|SHA-?1|SHA)"/i, '$1"SHA-256"').replace(/(\bMac\.getInstance\s*\(\s*)"Hmac(?:MD5|SHA1)"/i, '$1"HmacSHA256"').replace(/(\bnew\s+SecretKeySpec\s*\([^;]*?,\s*)"Hmac(?:MD5|SHA1)"/g, '$1"HmacSHA256"').replace(/\bDigestUtils\.(?:md5|sha1|sha)Hex\s*\(/g, "DigestUtils.sha256Hex(").replace(/\bDigestUtils\.(?:md5|sha1|sha)\s*\(/g, "DigestUtils.sha256(");
  return hashCompat(file, findings, "java", edit, { algo: "SHA-256" });
}
function tlsContext(file, findings) {
  const r = editLines(file, lines4(findings), (t) => t.replace(/(\bSSLContext\.getInstance\s*\(\s*)"(?:SSL|SSLv2|SSLv3|TLSv1|TLSv1\.1)"/, '$1"TLS"'));
  return r.changes.length ? ok(r.content, r.changes, ['SSLContext "TLS" uses the JDK defaults: TLS 1.3 and 1.2 on Java 11+, and TLS 1.2 on Java 8u261+. Clients limited to TLS 1.0 or 1.1 can no longer connect.']) : fail("no SSLContext.getInstance on the flagged lines");
}
function tlsProtocols2(file, findings) {
  let content = file.content;
  const changes = [];
  const targets = new Set(lines4(findings));
  const code2 = stripComments(content, "java");
  for (const m of [...all(/\bsetEnabledProtocols\s*\(\s*new\s+String\s*\[\s*\]\s*\{/, code2)].reverse()) {
    const line = lineOf(code2, m.index);
    if (!targets.has(line)) continue;
    const open2 = m.index + m[0].length - 1;
    const close = matchBracket(code2, open2, "java");
    if (close < 0) return fail("setEnabledProtocols array is not closed");
    const items = splitArgs(code2, open2, close, "java").map(([a, b]) => content.slice(a, b).trim());
    if (!items.every((i) => /^"[\w.]+"$/.test(i))) return fail("setEnabledProtocols lists something other than string literals");
    const kept = items.filter((i) => !/^"(SSLv2|SSLv3|TLSv1|TLSv1\.1)"$/.test(i));
    const next = kept.length ? kept : ['"TLSv1.3"', '"TLSv1.2"'];
    const before = content.slice(open2, close + 1);
    const after = `{${next.join(", ")}}`;
    content = content.slice(0, open2) + after + content.slice(close + 1);
    changes.unshift({ file: file.path, line, before: `${m[0].slice(0, -1).trim()}${before.replace(/\s+/g, " ")}`, after: `${m[0].slice(0, -1).trim()}${after}` });
  }
  return changes.length ? ok(content, changes, ["Peers limited to TLS 1.0 or 1.1 can no longer connect."]) : fail("setEnabledProtocols not on the flagged lines");
}
function rsaKeySize3(file, findings) {
  const r = editLines(
    file,
    lines4(findings),
    (t) => t.replace(/(\.initialize\s*\(\s*|\bnew\s+RSAKeyGenParameterSpec\s*\(\s*)(\d+)/, (m, a, n) => Number(n) < 2048 ? `${a}3072` : m)
  );
  return r.changes.length ? ok(r.content, r.changes, ["Only newly generated keys change. Rotate keys already issued at the old size."]) : fail("RSA key size not on the flagged lines");
}
function cipherToGcm3(file, findings) {
  const content = file.content;
  const code2 = stripComments(content, "java");
  const targets = new Set(lines4(findings));
  const edits = [];
  const changes = [];
  const directions = /* @__PURE__ */ new Set();
  let needsBuffer = false;
  let handled = 0;
  const methods = functionsIn(content, code2, "java");
  const touched = [];
  const used = (name) => new RegExp(`\\b${name}\\b`).test(code2);
  const fresh2 = (base) => {
    if (!used(base)) return base;
    for (let i = 2; ; i++) if (!used(`${base}${i}`)) return `${base}${i}`;
  };
  for (const m of all(/(?:\b(?:final\s+)?(?:Cipher|var)\s+)(\w+)\s*=\s*Cipher\.getInstance\s*\(\s*("AES(?:\/ECB\/\w+)?")\s*\)\s*;/i, code2)) {
    if (!targets.has(lineOf(code2, m.index))) continue;
    const name = m[1];
    const after2 = m.index + m[0].length;
    const initRe = new RegExp(`\\b${name}\\.init\\s*\\(`, "g");
    initRe.lastIndex = after2;
    const init = initRe.exec(code2);
    if (!init) return fail(`${name}.init not found`);
    const initOpen = init.index + init[0].length - 1;
    const initClose = matchBracket(code2, initOpen, "java");
    const initArgs = initClose > 0 ? splitArgs(code2, initOpen, initClose, "java").map(([a, b]) => content.slice(a, b).trim()) : [];
    if (initArgs.length !== 2) return fail(`${name}.init does not take exactly a mode and a key`);
    const mode = initArgs[0].match(/^Cipher\.(ENCRYPT_MODE|DECRYPT_MODE)$/)?.[1];
    if (!mode) return fail(`${name}.init mode is not Cipher.ENCRYPT_MODE or Cipher.DECRYPT_MODE`);
    const key = initArgs[1];
    const finRe = new RegExp(`\\b${name}\\.doFinal\\s*\\(`, "g");
    finRe.lastIndex = initClose;
    const fin = finRe.exec(code2);
    if (!fin) return fail(`${name}.doFinal not found`);
    const between = code2.slice(after2, fin.index);
    if (new RegExp(`\\b${name}\\.(update|updateAAD|init)\\b|\\b${name}\\s*=`).test(between.slice(initClose - after2 + 1))) return fail(`${name} is used in a streaming or re-initialised way`);
    const finOpen = fin.index + fin[0].length - 1;
    const finClose = matchBracket(code2, finOpen, "java");
    const finArgs = finClose > 0 ? splitArgs(code2, finOpen, finClose, "java").map(([a, b]) => content.slice(a, b).trim()) : [];
    if (finArgs.length !== 1) return fail(`${name}.doFinal does not take a single input`);
    const input = finArgs[0];
    const finLineStart = lineStart(content, lineOf(content, fin.index));
    const prevChar = code2.slice(0, finLineStart).trimEnd().slice(-1);
    if (![";", "{", "}"].includes(prevChar)) return fail(`${name}.doFinal is inside a multi-line statement`);
    if (lineOf(content, fin.index) <= lineOf(content, initClose)) return fail(`${name}.doFinal shares a line with init`);
    const initLineStart = lineStart(content, lineOf(content, init.index));
    if (code2.slice(initLineStart, init.index).trim()) return fail(`${name}.init does not start its line`);
    const initEnd = code2.indexOf(";", initClose);
    if (initEnd < 0 || code2.slice(initClose + 1, initEnd).trim()) return fail(`${name}.init is part of a larger expression`);
    const indent = indentOf(content.slice(initLineStart));
    const literal = m.index + m[0].indexOf(m[2]);
    const regionStart = lineStart(content, lineOf(content, m.index));
    const regionEnd = (() => {
      const n = content.indexOf("\n", finClose);
      return n === -1 ? content.length : n;
    })();
    const local = [{ start: literal, end: literal + m[2].length, text: '"AES/GCM/NoPadding"' }];
    const method = enclosing(methods, m.index);
    if (!method || method.expression) return fail(`${name} is not inside a plain method`);
    const methodBody = code2.slice(method.bodyStart, method.end);
    if (mode === "ENCRYPT_MODE") {
      const beforeName = method.header.slice(0, method.header.search(new RegExp(`\\b${method.name}\\s*\\(`)));
      if (!/\bString\s+$/.test(beforeName)) return fail(`${method.name}() does not return a String, so its ciphertext cannot carry a version prefix`);
      const returns = [...methodBody.matchAll(/\breturn\s+/g)];
      if (returns.length !== 1) return fail(`${method.name}() does not have a single return`);
      const at = method.bodyStart + returns[0].index + returns[0][0].length;
      local.push({ start: at, end: at, text: `"${VERSION_PREFIX}" + ` });
    } else {
      const param = method.params.filter((p) => new RegExp(`\\b${p}\\b`).test(input) && new RegExp(`(?<!final\\s+)\\bString\\s+${p}\\b`).test(method.header));
      if (param.length !== 1) return fail(`${method.name}() does not decrypt a String parameter, so it cannot check the version first`);
      const P = param[0];
      const first = method.bodyStart + (/\S/.exec(content.slice(method.bodyStart))?.index ?? 0);
      const firstLine = lineStart(content, lineOf(content, first));
      const ind = indentOf(content.slice(firstLine));
      local.push({ start: firstLine, end: firstLine, text: `${ind}if (!${P}.startsWith("${VERSION_PREFIX}")) return ${legacyName("java", method.name)}(${method.params.join(", ")});
${ind}${P} = ${P}.substring(${VERSION_PREFIX.length});
` });
      local.push({ start: method.end, end: method.end, text: legacyCopy(content, method, "java", legacyName("java", method.name), "Decrypts values written before the AES-GCM migration. Delete once none remain.") });
    }
    touched.push({ fn: method, mode });
    if (mode === "ENCRYPT_MODE") {
      const iv = fresh2(`${name}Iv`);
      const out = fresh2(`${name}Out`);
      local.push({ start: initLineStart, end: initLineStart, text: `${indent}byte[] ${iv} = new byte[12];
${indent}new SecureRandom().nextBytes(${iv});
` });
      local.push({ start: init.index, end: initClose + 1, text: `${name}.init(Cipher.ENCRYPT_MODE, ${key}, new GCMParameterSpec(128, ${iv}))` });
      const finIndent = indentOf(content.slice(finLineStart));
      local.push({ start: finLineStart, end: finLineStart, text: `${finIndent}byte[] ${out} = ${name}.doFinal(${input});
` });
      local.push({ start: fin.index, end: finClose + 1, text: `ByteBuffer.allocate(${iv}.length + ${out}.length).put(${iv}).put(${out}).array()` });
      needsBuffer = true;
    } else {
      let source = input;
      if (!/^\w+$/.test(input)) {
        const idents = [...input.matchAll(/(?<![.\w])([a-z_]\w*)/g)].map((x) => x[1]);
        const declaredBetween = idents.some((id) => new RegExp(`\\b[\\w<>\\[\\]]+\\s+${id}\\s*[=;]`).test(code2.slice(initClose, fin.index)));
        if (declaredBetween) return fail(`${name}.doFinal input depends on values computed after init`);
        source = fresh2(`${name}In`);
        local.push({ start: initLineStart, end: initLineStart, text: `${indent}byte[] ${source} = ${input};
` });
      }
      local.push({ start: init.index, end: initClose + 1, text: `${name}.init(Cipher.DECRYPT_MODE, ${key}, new GCMParameterSpec(128, ${source}, 0, 12))` });
      local.push({ start: fin.index, end: finClose + 1, text: `${name}.doFinal(${source}, 12, ${source}.length - 12)` });
    }
    directions.add(mode);
    edits.push(...local);
    handled++;
    void regionStart;
    void regionEnd;
  }
  const flagged = findings.length;
  if (handled < flagged) return fail("not every AES/ECB cipher in this file has the plain getInstance, init, doFinal shape");
  if (!(directions.has("ENCRYPT_MODE") && directions.has("DECRYPT_MODE"))) return fail("encrypt and decrypt are not both in this file, so changing the format here would break the other side");
  let next = apply(content, edits);
  next = addJavaImports(next, ["java.security.SecureRandom", "javax.crypto.spec.GCMParameterSpec", ...needsBuffer ? ["java.nio.ByteBuffer"] : []]);
  const after = functionsIn(next, stripComments(next, "java"), "java");
  const whole = (t, f) => t.slice(lineStart(t, lineOf(t, f.start)), f.end);
  for (const { fn, mode } of touched) {
    const a = after.find((x) => x.name === fn.name);
    if (a) changes.push({ file: file.path, line: lineOf(next, a.start), before: whole(content, fn), after: whole(next, a), label: `${fn.name}() ${mode === "ENCRYPT_MODE" ? "writes the new format" : "reads both formats"}` });
    const legacy = mode === "DECRYPT_MODE" ? after.find((x) => x.name === legacyName("java", fn.name)) : null;
    if (legacy) changes.push({ file: file.path, line: lineOf(next, legacy.start), before: "", after: whole(next, legacy), label: `${legacy.name}() added: legacy read path` });
  }
  const enc = touched.find((t) => t.mode === "ENCRYPT_MODE").fn.name;
  const migrations = touched.filter((t) => t.mode === "DECRYPT_MODE").map((t) => cipherMigration({ enc, dec: t.fn.name, legacy: legacyName("java", t.fn.name), old: "AES/ECB, Base64 strings", format: "AES/GCM/NoPadding", header: `"${VERSION_PREFIX}"` }));
  return ok(next, dedent(changes).sort((a, b) => a.line - b.line), ["The key is unchanged. AES-GCM accepts the same 128, 192 or 256-bit AES key."], { migrations });
}
function apply(text, edits) {
  const sorted = [...edits].sort((a, b) => b.start - a.start || b.end - b.start - (a.end - a.start));
  let out = text;
  for (const e of sorted) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  return out;
}
function dedent(changes) {
  return changes.map((c) => {
    const pad = Math.min(...[...c.before.split("\n"), ...c.after.split("\n")].filter((l) => l.trim()).map((l) => indentOf(l).length));
    const strip = (s) => s.split("\n").map((l) => l.slice(pad)).join("\n");
    return { ...c, before: strip(c.before), after: strip(c.after) };
  });
}
var lines4;
var init_java2 = __esm({
  "src/engine/fixes/java.ts"() {
    "use strict";
    init_compat();
    init_functions();
    init_util();
    init_source();
    init_types2();
    lines4 = (fs) => fs.map((f) => f.line);
  }
});

// src/engine/fixes/js.ts
function hashUpgrade4(file, findings) {
  const edit = (t) => t.replace(/\bcreate(Hash|Hmac)\s*\(\s*(['"])(md5|sha1|sha-1)\2/gi, (_m, kind, q) => `create${kind}(${q}sha256${q}`);
  return hashCompat(file, findings, "js", edit, { q: quoteOf(file.content), algo: "SHA-256" });
}
function cryptoBinding(code2) {
  return code2.match(/(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"](?:node:)?crypto['"]\s*\)/)?.[1] ?? code2.match(/import\s+\*\s+as\s+(\w+)\s+from\s+['"](?:node:)?crypto['"]/)?.[1] ?? code2.match(/import\s+(\w+)\s*(?:,\s*\{[^}]*\})?\s+from\s+['"](?:node:)?crypto['"]/)?.[1] ?? null;
}
function ensureCrypto(file, content) {
  const code2 = stripComments(content, "js");
  const existing = cryptoBinding(code2);
  if (existing) return { name: existing, content, added: null };
  const taken = /\b(?:const|let|var|function|class)\s+crypto\b|\bimport\s+crypto\b/.test(code2);
  const name = taken ? "nodeCrypto" : "crypto";
  const q = quoteOf(content);
  const s = semiOf(content);
  const esm = /\.(mjs|mts|ts|tsx)$/.test(file.path) || /^\s*(import|export)\s/m.test(code2);
  const stmt = esm ? `import * as ${name} from ${q}node:crypto${q}${s}` : `const ${name} = require(${q}node:crypto${q})${s}`;
  const linesArr = content.split("\n");
  let insertAt = 0;
  const codeLines = code2.split("\n");
  for (let i = 0; i < codeLines.length; i++) {
    const l = codeLines[i];
    if (/^#!/.test(l) || /^\s*['"]use (strict|client|server)['"]/.test(l)) insertAt = i + 1;
    else if (esm ? /^\s*import\s.*from\s|^\s*import\s+['"]/.test(l) : /^\s*(?:const|let|var)\s+[\w{}\s,:]+=\s*require\(/.test(l)) insertAt = i + 1;
    else if (/\S/.test(l) && insertAt > 0 && !/^\s*$/.test(l) && !/^\s*(import|const|let|var)\b/.test(l)) break;
  }
  linesArr.splice(insertAt, 0, stmt);
  return { name, content: linesArr.join("\n"), added: stmt };
}
function secureRandom(file, findings) {
  const { name, content: withImport, added } = ensureCrypto(file, file.content);
  const shift = added ? 1 : 0;
  let content = withImport;
  const changes = [];
  for (const line of [...new Set(lines5(findings))].sort((a, b) => b - a)) {
    const ln = line + shift;
    const start = lineStart(content, ln);
    const endIdx = content.indexOf("\n", start);
    const end = endIdx === -1 ? content.length : endIdx;
    const before = content.slice(start, end);
    const code2 = stripComments(content, "js");
    const hits = [...all(/\bMath\.random\s*\(\s*\)/, code2.slice(start, end))].map((m) => start + m.index).reverse();
    for (const at of hits) {
      const rest = content.slice(at);
      const t36 = rest.match(/^Math\.random\(\)\.toString\(\s*36\s*\)(?:\.(?:substring|substr|slice)\(\s*2\s*(?:,\s*\d+\s*)?\))?/);
      if (t36) {
        content = content.slice(0, at) + `${name}.randomBytes(16).toString(${quoteOf(content)}hex${quoteOf(content)})` + content.slice(at + t36[0].length);
        continue;
      }
      const floorAt = content.slice(0, at).search(/Math\.floor\(\s*$/);
      const mul = rest.match(/^Math\.random\(\)\s*\*\s*/);
      if (floorAt >= 0 && mul) {
        const open2 = content.indexOf("(", floorAt);
        const close = matchBracket(content, open2, "js");
        if (close < 0) continue;
        const expr = content.slice(at + mul[0].length, close).trim();
        if (!expr) continue;
        content = content.slice(0, floorAt) + `${name}.randomInt(${expr})` + content.slice(close + 1);
      }
    }
    const newEnd = content.indexOf("\n", start);
    const after = content.slice(start, newEnd === -1 ? content.length : newEnd);
    if (after !== before) changes.unshift({ file: file.path, line, before: before.trim(), after: after.trim() });
  }
  if (!changes.length) return fail("no rewritable Math.random expression on the flagged lines");
  if (added) changes.unshift({ file: file.path, line: 1, before: "", after: added });
  return ok(content, changes, [
    "Tokens built with Math.random().toString(36) are now 32 hex characters from crypto.randomBytes(16) (128 bits). Check length limits on columns or validators that accept these tokens."
  ]);
}
function tlsMinVersion2(file, findings) {
  const q = quoteOf(file.content);
  const r = editLines(
    file,
    lines5(findings),
    (t) => t.replace(/\bminVersion\s*:\s*(['"])(?:TLSv1(?:\.1)?|SSLv3)\1/, (_m, qq) => `minVersion: ${qq}TLSv1.2${qq}`).replace(/\bsecureProtocol\s*:\s*(['"])(?:SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:server_|client_)?method\1/, `minVersion: ${q}TLSv1.2${q}`)
  );
  return r.changes.length ? ok(r.content, r.changes, ["Clients that only speak TLS 1.0 or 1.1 (Windows 7-era and older) can no longer connect."]) : fail("no TLS version option on the flagged lines");
}
function tlsCiphers2(file, findings) {
  const r = editLines(file, lines5(findings), (t) => t.replace(/\bciphers\s*:\s*(['"])[^'"]+\1/, (_m, q) => `ciphers: ${q}${MOZILLA_INTERMEDIATE}${q}`));
  return r.changes.length ? ok(r.content, r.changes) : fail("no ciphers option on the flagged lines");
}
function tlsHybridPq2(file, findings, facts) {
  const major = nearest(facts.nodeMajorByDir, file.path);
  const modern = major != null && major >= 24;
  const r = editLines(
    file,
    lines5(findings),
    (t) => t.replace(/\becdhCurve\s*:\s*(['"])([^'"]+)\1/, (_m, q, curves) => {
      if (!modern) return `ecdhCurve: ${q}auto${q}`;
      const list = curves.split(":").filter((c) => c && c.toUpperCase() !== "X25519MLKEM768");
      return `ecdhCurve: ${q}${["X25519MLKEM768", ...list].join(":")}${q}`;
    })
  );
  if (!r.changes.length) return fail("no ecdhCurve option on the flagged lines");
  return ok(r.content, r.changes, [
    modern ? `This package pins Node ${major}, whose OpenSSL supports X25519MLKEM768, so the hybrid group is listed first and the existing curves stay as fallbacks for older clients.` : "The Node version is not pinned to 24 or later, so the curve list is set to OpenSSL's defaults ('auto'). On Node 24+ those defaults include X25519MLKEM768; on older Node they stay classical but keep working."
  ]);
}
function rsaKeySize4(file, findings) {
  const content = file.content;
  const code2 = stripComments(content, "js");
  let out = content;
  const changes = [];
  const targets = new Set(lines5(findings));
  const hits = [...all(/\bgenerateKeyPair(?:Sync)?\s*\(\s*(['"])rsa(?:-pss)?\1/, code2)].reverse();
  for (const m of hits) {
    const line = code2.slice(0, m.index).split("\n").length;
    if (!targets.has(line)) continue;
    const open2 = code2.indexOf("(", m.index);
    const close = matchBracket(code2, open2, "js");
    if (close < 0) continue;
    const seg = out.slice(open2, close);
    const next = seg.replace(/(modulusLength\s*:\s*)(\d+)/, (mm, p, n) => Number(n) < 2048 ? `${p}3072` : mm);
    if (next === seg) continue;
    out = out.slice(0, open2) + next + out.slice(close);
    changes.unshift({ file: file.path, line, before: seg.match(/modulusLength\s*:\s*\d+/)?.[0] ?? "", after: "modulusLength: 3072" });
  }
  return changes.length ? ok(out, changes, ["Only newly generated keys change. Keys already issued at the old size should be rotated."]) : fail("no RSA keygen on the flagged lines");
}
function jwtPin2(file, findings) {
  let content = file.content;
  const changes = [];
  const q = quoteOf(content);
  const noneLines = findings.filter((f) => f.ruleId === "js.jwt-alg-none").map((f) => f.line);
  if (noneLines.length) {
    const r = editLines(
      { ...file, content },
      noneLines,
      (t) => t.replace(/(algorithms\s*:\s*\[)([^\]]*)\]/, (_m, head, list) => {
        const kept = list.split(",").map((s) => s.trim()).filter((s) => s && !/^['"]none['"]$/i.test(s));
        return `${head}${kept.join(", ")}]`;
      }).replace(/(algorithm\s*:\s*)(['"])none\2/i, `$1${q}HS256${q}`)
    );
    if (r.changes.some((c) => /\[\s*\]/.test(c.after))) return fail("removing none would leave no accepted algorithm");
    content = r.content;
    changes.push(...r.changes);
  }
  const code2 = stripComments(content, "js");
  const binds = jwtBindings(code2);
  const names = [...binds.ns.map((n) => `${n}\\.verify`), ...binds.verify];
  const targets = new Map(findings.filter((f) => f.ruleId === "js.jwt-unpinned").map((f) => [f.line, String(f.data?.alg ?? "")]));
  if (names.length && targets.size) {
    const calls = [...all(new RegExp(`(?:^|[^\\w$.])(${names.join("|")})\\s*\\(`), code2)].reverse();
    for (const m of calls) {
      const at = m.index + m[0].indexOf(m[1]);
      const line = code2.slice(0, at).split("\n").length;
      const alg = targets.get(line);
      if (!alg) continue;
      const open2 = m.index + m[0].length - 1;
      const close = matchBracket(code2, open2, "js");
      const args = splitArgs(code2, open2, close, "js");
      const opt = `algorithms: [${q}${alg}${q}]`;
      const before = content.slice(at, close + 1);
      if (args.length === 2) {
        content = content.slice(0, args[1][1]) + `, { ${opt} }` + content.slice(args[1][1]);
      } else {
        const third = content.slice(args[2][0], args[2][1]);
        const lead = third.length - third.trimStart().length;
        const pos = args[2][0] + lead;
        if (third.trim().startsWith("{")) {
          const inner = third.trim().slice(1).trim();
          content = content.slice(0, pos + 1) + (inner.startsWith("}") ? ` ${opt} ` : ` ${opt},`) + content.slice(pos + 1);
        } else {
          content = content.slice(0, pos) + `{ ${opt} }, ` + content.slice(pos);
        }
      }
      const newClose = matchBracket(content, open2, "js");
      changes.unshift({ file: file.path, line, before: before.replace(/\s+/g, " "), after: content.slice(at, newClose + 1).replace(/\s+/g, " ") });
    }
  }
  return changes.length ? ok(content, changes, ["Tokens signed with any other algorithm are now rejected. That is the point, but check any second issuer (another service, a test fixture) signs with the pinned algorithm."]) : fail("no JWT call to change");
}
var lines5;
var init_js2 = __esm({
  "src/engine/fixes/js.ts"() {
    "use strict";
    init_compat();
    init_assets();
    init_facts();
    init_js();
    init_util();
    init_source();
    init_types2();
    lines5 = (fs) => fs.map((f) => f.line);
  }
});

// src/engine/fixes/python.ts
function hashUpgrade5(file, findings) {
  const edit = (t) => t.replace(/\bhashlib\.(md5|sha1)\b/g, "hashlib.sha256").replace(/\bhashlib\.new\s*\(\s*(['"])(?:md5|sha1)\1/g, (_m, q) => `hashlib.new(${q}sha256${q}`).replace(/digestmod\s*=\s*(['"])(?:md5|sha1)\1/g, (_m, q) => `digestmod=${q}sha256${q}`);
  return hashCompat(file, findings, "python", edit, { algo: "SHA-256" });
}
function ensureImport(content, module) {
  if (new RegExp(`^import\\s+${module}\\b|^from\\s+${module}\\s+import`, "m").test(content)) return { content, added: false, at: 0 };
  const ls = content.split("\n");
  let at = 0;
  let inDoc = false;
  for (let i = 0; i < ls.length; i++) {
    const l = ls[i];
    if (i === 0 && /^#!/.test(l)) at = 1;
    if (/^("""|''')/.test(l) && i <= at + 1) {
      inDoc = !(l.length > 3 && /("""|''')\s*$/.test(l.slice(3)));
      at = i + 1;
      continue;
    }
    if (inDoc) {
      if (/("""|''')/.test(l)) inDoc = false;
      at = i + 1;
      continue;
    }
    if (/^(import|from)\s+\S+/.test(l)) at = i + 1;
  }
  ls.splice(at, 0, `import ${module}`);
  return { content: ls.join("\n"), added: true, at: at + 1 };
}
function secureRandom2(file, findings) {
  let content = file.content;
  const changes = [];
  for (const line of [...new Set(lines6(findings))].sort((a, b) => b - a)) {
    const start = lineStart(content, line);
    const endIdx = content.indexOf("\n", start);
    const end = endIdx === -1 ? content.length : endIdx;
    const before = content.slice(start, end);
    let cursor = end;
    for (; ; ) {
      const code3 = stripComments(content, "python");
      const seg = code3.slice(start, cursor);
      const idx = Math.max(seg.lastIndexOf("random.choice("), seg.lastIndexOf("random.choices("), seg.lastIndexOf("random.getrandbits("), seg.lastIndexOf("random.randint("), seg.lastIndexOf("random.randrange("));
      if (idx < 0) break;
      const at = start + idx;
      if (at > 0 && /[\w.]/.test(content[at - 1])) {
        cursor = at;
        continue;
      }
      const fn = content.slice(at).match(/^random\.(\w+)\(/)[1];
      const open2 = at + `random.${fn}`.length;
      const close = matchBracket(code3, open2, "python");
      if (close < 0) break;
      const args = splitArgs(code3, open2, close, "python").map(([a, b]) => content.slice(a, b).trim());
      let repl = null;
      if (fn === "choice") repl = `secrets.choice(${args.join(", ")})`;
      else if (fn === "getrandbits") repl = `secrets.randbits(${args.join(", ")})`;
      else if (fn === "randrange" && args.length === 1) repl = `secrets.randbelow(${args[0]})`;
      else if (fn === "randint" && args.length === 2 && args.every((a) => /^\d+$/.test(a))) {
        const lo = Number(args[0]);
        const hi = Number(args[1]);
        const wrapped = content[at - 1] === "(" && content[close + 1] === ")";
        repl = lo === 0 ? `secrets.randbelow(${hi + 1})` : wrapped ? `secrets.randbelow(${hi - lo + 1}) + ${lo}` : `(secrets.randbelow(${hi - lo + 1}) + ${lo})`;
      } else if (fn === "choices" && args.length === 2 && /^k\s*=/.test(args[1])) {
        repl = `[secrets.choice(${args[0]}) for _ in range(${args[1].replace(/^k\s*=\s*/, "")})]`;
      }
      if (repl) content = content.slice(0, at) + repl + content.slice(close + 1);
      cursor = at;
    }
    const newEnd = content.indexOf("\n", start);
    const after = content.slice(start, newEnd === -1 ? content.length : newEnd);
    if (after !== before) changes.unshift({ file: file.path, line, before: before.trim(), after: after.trim() });
  }
  if (!changes.length) return fail("no rewritable random call on the flagged lines");
  const imp = ensureImport(content, "secrets");
  content = imp.content;
  if (imp.added) changes.unshift({ file: file.path, line: imp.at, before: "", after: "import secrets" });
  const code2 = stripComments(content, "python");
  if (!/\brandom\./.test(code2.replace(/^import random\s*$/m, ""))) content = content.replace(/^import random[ \t]*\n/m, "");
  return ok(content, changes);
}
function tlsMinVersion3(file, findings) {
  let content = file.content;
  const changes = [];
  for (const line of [...new Set(lines6(findings))].sort((a, b) => b - a)) {
    const start = lineStart(content, line);
    const endIdx = content.indexOf("\n", start);
    const end = endIdx === -1 ? content.length : endIdx;
    const text = content.slice(start, end);
    let next = text.replace(/\bminimum_version\s*=\s*ssl\.TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1|MINIMUM_SUPPORTED)\b/, "minimum_version = ssl.TLSVersion.TLSv1_2");
    let extra = "";
    const ctx = text.match(/^(\s*)([\w.]+)\s*=\s*ssl\.SSLContext\(\s*(?:protocol\s*=\s*)?ssl\.PROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\s*\)\s*$/);
    if (ctx) {
      next = `${ctx[1]}${ctx[2]} = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)`;
      if (!new RegExp(`${ctx[2].replace(/\./g, "\\.")}\\.minimum_version\\s*=`).test(content)) extra = `
${indentOf(text)}${ctx[2]}.minimum_version = ssl.TLSVersion.TLSv1_2`;
    }
    if (next === text && !extra) continue;
    content = content.slice(0, start) + next + extra + content.slice(end);
    changes.unshift({ file: file.path, line, before: text.trim(), after: (next + extra).trim().replace(/\n\s*/g, "; ") });
  }
  return changes.length ? ok(content, changes, ["Clients limited to TLS 1.0 or 1.1 can no longer connect."]) : fail("TLS context shape not recognised");
}
function tlsCiphers3(file, findings) {
  const r = editLines(file, lines6(findings), (t) => t.replace(/\.set_ciphers\s*\(\s*(['"])[^'"]+\1/, (_m, q) => `.set_ciphers(${q}${MOZILLA_INTERMEDIATE}${q}`));
  return r.changes.length ? ok(r.content, r.changes) : fail("no set_ciphers on the flagged lines");
}
function tlsHybridPq3(file, findings) {
  const q = quoteOf(file.content);
  void q;
  const r = editLines(
    file,
    lines6(findings),
    (t) => /\.set_ecdh_curve\s*\(/.test(t) ? `${indentOf(t)}# Keytate Fix: removed set_ecdh_curve so OpenSSL's default groups apply (X25519MLKEM768 on OpenSSL 3.5+).` : t
  );
  return r.changes.length ? ok(r.content, r.changes, ["If the curve was pinned for a compliance profile (for example FIPS P-256 only), close this PR."]) : fail("no set_ecdh_curve on the flagged lines");
}
function rsaKeySize5(file, findings) {
  const r = editLines(
    file,
    lines6(findings),
    (t) => t.replace(/(key_size\s*=\s*)(\d+)/, (m, p, n) => Number(n) < 2048 ? `${p}3072` : m).replace(/(\bRSA\.generate\s*\(\s*)(\d+)/, (m, p, n) => Number(n) < 2048 ? `${p}3072` : m).replace(/(\brsa\.newkeys\s*\(\s*)(\d+)/, (m, p, n) => Number(n) < 2048 ? `${p}3072` : m)
  );
  return r.changes.length ? ok(r.content, r.changes, ["Only newly generated keys change. Rotate keys already issued at the old size."]) : fail("key size not on the flagged line (multi-line call)");
}
function jwtPin3(file, findings) {
  let content = file.content;
  const changes = [];
  const q = quoteOf(content);
  for (const f of [...findings].sort((a, b) => b.line - a.line)) {
    const code2 = stripComments(content, "python");
    const start = lineStart(content, f.line);
    const at = code2.indexOf("jwt.decode", start);
    if (at < 0) continue;
    const open2 = code2.indexOf("(", at);
    const close = matchBracket(code2, open2, "python");
    if (close < 0) continue;
    const before = content.slice(at, close + 1);
    let after = before;
    if (f.ruleId === "py.jwt-alg-none") {
      after = before.replace(/(algorithms\s*=\s*\[)([^\]]*)\]/, (_m, h, list) => `${h}${list.split(",").map((s) => s.trim()).filter((s) => s && !/^['"]none['"]$/i.test(s)).join(", ")}]`);
      if (/algorithms\s*=\s*\[\s*\]/.test(after)) return fail("removing none would leave no accepted algorithm");
    } else if (f.ruleId === "py.jwt-unpinned" && f.data?.alg) {
      const inner = before.slice(0, -1).replace(/[\s,]*$/, "");
      after = `${inner}, algorithms=[${q}${f.data.alg}${q}])`;
    }
    if (after === before) continue;
    content = content.slice(0, at) + after + content.slice(close + 1);
    changes.unshift({ file: file.path, line: f.line, before: before.replace(/\s+/g, " "), after: after.replace(/\s+/g, " ") });
  }
  return changes.length ? ok(content, changes, ["Tokens signed with any other algorithm are now rejected."]) : fail("no jwt.decode call to change");
}
var lines6;
var init_python2 = __esm({
  "src/engine/fixes/python.ts"() {
    "use strict";
    init_compat();
    init_assets();
    init_source();
    init_types2();
    lines6 = (fs) => fs.map((f) => f.line);
  }
});

// src/engine/fixes/registry.ts
var CODEMODS, CODEMOD_KIND, ASSISTABLE;
var init_registry = __esm({
  "src/engine/fixes/registry.ts"() {
    "use strict";
    init_config2();
    init_csharp2();
    init_go2();
    init_js_cipher();
    init_java2();
    init_js2();
    init_python2();
    init_compat();
    CODEMODS = {
      "js.hash-upgrade": hashUpgrade4,
      "js.cipher-gcm": cipherToGcm2,
      "js.secure-random": secureRandom,
      "js.tls-min-version": tlsMinVersion2,
      "js.tls-ciphers": tlsCiphers2,
      "js.tls-hybrid-pq": tlsHybridPq2,
      "js.rsa-key-size": withKeygenCompat("js", rsaKeySize4),
      "js.jwt-pin": jwtPin2,
      "py.hash-upgrade": hashUpgrade5,
      "py.secure-random": secureRandom2,
      "py.tls-min-version": tlsMinVersion3,
      "py.tls-ciphers": tlsCiphers3,
      "py.tls-hybrid-pq": tlsHybridPq3,
      "py.rsa-key-size": withKeygenCompat("python", rsaKeySize5),
      "py.jwt-pin": jwtPin3,
      "go.hash-upgrade": hashUpgrade2,
      "go.tls-min-version": tlsMinVersion,
      "go.tls-ciphers": tlsCiphers,
      "go.tls-hybrid-pq": tlsHybridPq,
      "go.rsa-key-size": withKeygenCompat("go", rsaKeySize2),
      "go.jwt-pin": jwtPin,
      "java.hash-upgrade": hashUpgrade3,
      "java.cipher-gcm": cipherToGcm3,
      "java.tls-context": tlsContext,
      "java.tls-protocols": tlsProtocols2,
      "java.rsa-key-size": withKeygenCompat("java", rsaKeySize3),
      "csharp.hash-upgrade": hashUpgrade,
      "csharp.cipher-gcm": cipherToGcm,
      "csharp.tls-protocols": tlsProtocols,
      "csharp.rsa-key-size": withKeygenCompat("csharp", rsaKeySize),
      "nginx.tls-protocols": nginxProtocols,
      "nginx.tls-ciphers": nginxCiphers,
      "nginx.tls-hybrid-pq": nginxHybridPq,
      "apache.tls-protocols": apacheProtocols,
      "apache.tls-ciphers": apacheCiphers,
      "caddy.tls-protocols": caddyProtocols,
      "caddy.tls-ciphers": caddyCiphers,
      "caddy.tls-hybrid-pq": caddyHybridPq,
      "openssl.min-protocol": opensslMinProtocol,
      "config.remove-line": removeLine,
      "config.tls-min-flag": tlsMinFlag,
      "config.rsa-bits": withKeygenCompat(null, rsaBits)
    };
    CODEMOD_KIND = Object.fromEntries(
      Object.keys(CODEMODS).map((id) => [id, /\.(hash-upgrade|cipher-gcm|rsa-key-size)$|^config\.rsa-bits$/.test(id) ? "format-changing" : "drop-in"])
    );
    ASSISTABLE = /* @__PURE__ */ new Set(["js.secure-random"]);
  }
});

// src/engine/fixes/validate.ts
import { spawn } from "node:child_process";
function pipe(cmd, args, input, timeoutMs = 15e3) {
  return new Promise((resolve3) => {
    let stderr = "";
    let settled = false;
    const done = (r) => {
      if (!settled) {
        settled = true;
        resolve3(r);
      }
    };
    const child = spawn(cmd, args, { stdio: ["pipe", "ignore", "pipe"], env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: "/nonexistent" } });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      done({ code: null, stderr: "timed out", missing: false });
    }, timeoutMs);
    child.on("error", (e) => {
      clearTimeout(timer);
      done({ code: null, stderr: e.message, missing: e.code === "ENOENT" });
    });
    child.stderr.on("data", (d) => {
      if (stderr.length < 2e3) stderr += d.toString();
    });
    child.on("close", (code2) => {
      clearTimeout(timer);
      done({ code: code2, stderr, missing: false });
    });
    child.stdin.on("error", () => {
    });
    child.stdin.end(input);
  });
}
function balanced(code2) {
  let depth = 0;
  for (const ch of code2) {
    if (ch === "{") depth++;
    else if (ch === "}" && --depth < 0) return false;
  }
  return depth === 0;
}
async function validateSyntax(file) {
  switch (file.language) {
    case "js":
      try {
        parseJs(file.path, file.content);
        return { ok: true, method: "Babel parse" };
      } catch (e) {
        return { ok: false, method: "Babel parse", detail: e.message };
      }
    case "python": {
      const r = await pipe(process.env.PYTHON_BIN ?? "python3", ["-I", "-c", "import ast,sys; ast.parse(sys.stdin.read())"], file.content);
      if (r.missing) return { ok: false, method: "python ast.parse", unavailable: true, detail: "python3 not installed" };
      return { ok: r.code === 0, method: "python ast.parse", detail: r.code === 0 ? void 0 : r.stderr.split("\n").filter(Boolean).pop() };
    }
    case "go": {
      const r = await pipe(process.env.GOFMT_BIN ?? "gofmt", ["-e"], file.content);
      if (r.missing) return { ok: false, method: "gofmt -e", unavailable: true, detail: "gofmt not installed" };
      return { ok: r.code === 0, method: "gofmt -e", detail: r.code === 0 ? void 0 : r.stderr.split("\n")[0] };
    }
    case "java":
    case "csharp": {
      const err = lexicalError(file.content, file.language);
      return { ok: !err, method: "lexical check (strings, comments, brackets)", detail: err ?? void 0 };
    }
    case "nginx":
    case "caddy": {
      const ok2 = balanced(stripComments(file.content, file.language));
      return { ok: ok2, method: "brace balance", detail: ok2 ? void 0 : "unbalanced braces" };
    }
    default:
      return { ok: true, method: "line-level edit (no parser)" };
  }
}
function lexicalError(src2, lang) {
  const stack = [];
  const close = { ")": "(", "]": "[", "}": "{" };
  let line = 1;
  let i = 0;
  const at = (k) => src2[i + k];
  while (i < src2.length) {
    const ch = src2[i];
    if (ch === "\n") {
      line++;
      i++;
      continue;
    }
    if (ch === "/" && at(1) === "/") {
      while (i < src2.length && src2[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && at(1) === "*") {
      const end = src2.indexOf("*/", i + 2);
      if (end < 0) return `unterminated comment on line ${line}`;
      line += src2.slice(i, end).split("\n").length - 1;
      i = end + 2;
      continue;
    }
    if (src2.startsWith('"""', i)) {
      const end = src2.indexOf('"""', i + 3);
      if (end < 0) return `unterminated text block on line ${line}`;
      line += src2.slice(i, end).split("\n").length - 1;
      i = end + 3;
      continue;
    }
    const verbatim = lang === "csharp" && ch === '"' && (src2[i - 1] === "@" || src2[i - 1] === "$" && src2[i - 2] === "@");
    if (ch === '"' || ch === "'") {
      let k = i + 1;
      for (; ; ) {
        if (k >= src2.length || !verbatim && src2[k] === "\n") return `unterminated ${ch === "'" ? "character literal" : "string"} on line ${line}`;
        if (!verbatim && src2[k] === "\\") {
          k += 2;
          continue;
        }
        if (src2[k] === ch) {
          if (verbatim && src2[k + 1] === ch) {
            k += 2;
            continue;
          }
          break;
        }
        if (src2[k] === "\n") line++;
        k++;
      }
      i = k + 1;
      continue;
    }
    if (ch === "(" || ch === "[" || ch === "{") stack.push({ ch, line });
    else if (close[ch]) {
      const top = stack.pop();
      if (!top || top.ch !== close[ch]) return `unexpected ${ch} on line ${line}`;
    }
    i++;
  }
  const open2 = stack.pop();
  return open2 ? `unclosed ${open2.ch} from line ${open2.line}` : null;
}
var init_validate = __esm({
  "src/engine/fixes/validate.ts"() {
    "use strict";
    init_source();
    init_js_ast();
  }
});

// src/engine/fixes/plan.ts
function prDetail(p) {
  return { changes: p.changes.map((c) => ({ ...c, before: maskBlock(c.before), after: maskBlock(c.after) })), notes: [...new Set(p.notes)], validations: p.validations.map((v) => ({ file: v.file, method: v.v.method, ok: v.v.ok })), assisted: p.assisted, migrations: p.migrations, formatChanging: p.formatChanging };
}
async function check(original, content, targeted, facts) {
  const next = { ...original, content };
  const validation = await validateSyntax(next);
  if (!validation.ok && !validation.unavailable) return { ok: false, reason: `The fix did not pass ${validation.method}: ${validation.detail ?? "error"}.` };
  const before = scanFile(original, facts);
  const after = scanFile(next, facts);
  for (const ruleId of new Set(targeted.map((f) => f.ruleId))) {
    const want = before.filter((f) => f.ruleId === ruleId).length - targeted.filter((f) => f.ruleId === ruleId).length;
    const got = after.filter((f) => f.ruleId === ruleId).length;
    if (got > want) return { ok: false, reason: `After the fix, ${ruleId} still fired ${got} time(s) in this file.` };
  }
  const beforeRules = /* @__PURE__ */ new Map();
  for (const f of before) beforeRules.set(f.ruleId, (beforeRules.get(f.ruleId) ?? 0) + 1);
  for (const f of after) {
    if (f.tier === "quantum" && f.category === "asymmetric") continue;
    if (f.ruleId.endsWith(".legacy-read")) continue;
    const n = beforeRules.get(f.ruleId) ?? 0;
    if (n <= 0) return { ok: false, reason: `The fix introduced a new finding (${f.ruleId}).` };
    beforeRules.set(f.ruleId, n - 1);
  }
  return { ok: true, validation };
}
function onlyTouchedTargets(original, content) {
  if (original.language !== "js") return false;
  const TARGET = /createCipher|createDecipher|Math\.random|-ecb|des-|rc4/i;
  try {
    const before = parseJs(original.path, original.content);
    const after = parseJs(original.path, content);
    const afterSrc = after.program.body.map((n) => content.slice(n.start, n.end));
    for (const n of before.program.body) {
      const text = original.content.slice(n.start, n.end);
      if (!TARGET.test(text) && !afterSrc.includes(text)) return false;
    }
    const imports = (c) => [...stripComments(c, "js").matchAll(/(?:from|require\()\s*['"]([^'"]+)['"]/g)].map((m) => m[1]);
    const added = imports(content).filter((i) => !imports(original.content).includes(i));
    return added.every((i) => i === "node:crypto" || i === "crypto");
  } catch {
    return false;
  }
}
async function fixFile(file, findings, facts, assistant) {
  let content = file.content;
  const changes = [];
  const notes = [];
  const migrations = [];
  const declined = [];
  let formatChanging = false;
  const failed = [];
  const byMod = /* @__PURE__ */ new Map();
  for (const f of findings) if (f.fix.kind === "codemod") byMod.set(f.fix.codemod, [...byMod.get(f.fix.codemod) ?? [], f]);
  for (const [id, fs] of byMod) {
    const mod = CODEMODS[id];
    if (!mod) {
      failed.push({ codemod: id, error: `no codemod named ${id}`, findings: fs });
      continue;
    }
    const current = { ...file, content };
    const anchored = content === file.content ? fs : scanFile(current, facts).filter((f) => f.fix.kind === "codemod" && f.fix.codemod === id && fs.some((o) => o.ruleId === f.ruleId));
    const r = mod(current, anchored, facts);
    if (!r.ok) {
      failed.push({ codemod: id, error: r.error, findings: fs });
      continue;
    }
    for (const d of r.declined ?? []) {
      for (const f of fs) if (f.line === d.line || anchored.some((a) => a.line === d.line && a.ruleId === f.ruleId && a.fingerprint === f.fingerprint)) declined.push({ finding: f, reason: d.reason });
    }
    if (r.content === current.content) continue;
    if (CODEMOD_KIND[id] === "format-changing" && !r.migrations?.length) {
      failed.push({ codemod: id, error: "the fix changes a stored data format and no compatibility path could be built for it", findings: fs.filter((f) => !declined.some((d) => d.finding === f)) });
      continue;
    }
    content = r.content;
    changes.push(...r.changes);
    notes.push(...r.notes ?? []);
    migrations.push(...r.migrations ?? []);
    if (CODEMOD_KIND[id] === "format-changing") formatChanging = true;
  }
  let assisted = false;
  if (failed.length) {
    const retry = failed.every((f) => ASSISTABLE.has(f.codemod)) && assistant;
    if (!retry) return { ok: false, reason: `The automatic fix did not apply: ${failed.map((f) => f.error).join("; ")}.` };
    for (const f of failed) {
      const draft = await assistant.rewrite({ file: { ...file, content }, findings: f.findings, codemod: f.codemod }).catch(() => null);
      const guard = draft ? assistedDraftAllowed({ ...file, content }, draft, f.findings.map((x) => x.line)) : { ok: false, reason: "no draft" };
      if (!draft || !guard.ok || !onlyTouchedTargets({ ...file, content }, draft)) return { ok: false, reason: `The automatic fix did not apply (${f.error}), and a constrained model-assisted rewrite did not pass the checks.` };
      changes.push({ file: file.path, line: f.findings[0].line, before: "(see diff)", after: "node:crypto rewrite drafted by Claude, checked line by line against an allow-list" });
      content = draft;
      assisted = true;
    }
  }
  const declinedSet = new Set(declined.map((d) => d.finding));
  const fixed = findings.filter((f) => !declinedSet.has(f));
  if (content === file.content || !fixed.length) return { ok: false, reason: declined[0]?.reason ?? "The automatic fix made no change.", declined };
  const c = await check(file, content, fixed, facts);
  if (!c.ok) return { ok: false, reason: c.reason };
  return { ok: true, content, changes, notes, migrations, formatChanging, validation: c.validation, assisted, fixed, declined };
}
async function planFixes(scan, opts) {
  if (!opts.allowPrs) return { prs: [], issues: [] };
  const files = new Map(scan.files.map((f) => [f.path, f]));
  const prs = [];
  const issues = /* @__PURE__ */ new Map();
  const toIssue = (f, reason) => issues.set(f.category, [...issues.get(f.category) ?? [], { finding: f, reason }]);
  for (const f of scan.findings) {
    if (f.severity === "info") continue;
    if (f.fix.kind === "issue") toIssue(f, f.fix.reason);
  }
  for (const category of PR_CATEGORIES) {
    const fixable = scan.findings.filter((f) => f.category === category && f.fix.kind === "codemod");
    if (!fixable.length) continue;
    const byFile = /* @__PURE__ */ new Map();
    for (const f of fixable) byFile.set(f.file, [...byFile.get(f.file) ?? [], f]);
    const plan = { category, files: [], changes: [], notes: [], findings: [], validations: [], assisted: [], migrations: [], formatChanging: false };
    for (const [path, fs] of byFile) {
      opts.onFile?.(path);
      const file = files.get(path);
      if (!file) {
        fs.forEach((f) => toIssue(f, "File could not be read for fixing."));
        continue;
      }
      if (opts.signal?.aborted) throw new Error("job deadline reached");
      const r = await fixFile(file, fs, scan.facts, opts.assistant ?? null);
      if (!r.ok) {
        const own = new Map((r.declined ?? []).map((d) => [d.finding, d.reason]));
        fs.forEach((f) => toIssue(f, own.get(f) ?? r.reason));
        continue;
      }
      r.declined.forEach((d) => toIssue(d.finding, d.reason));
      plan.files.push({ path, content: r.content });
      plan.changes.push(...r.changes);
      plan.notes.push(...r.notes);
      plan.migrations.push(...r.migrations);
      plan.formatChanging ||= r.formatChanging;
      plan.findings.push(...r.fixed);
      plan.validations.push({ file: path, v: r.validation });
      if (r.assisted) plan.assisted.push(path);
    }
    if (plan.files.length) prs.push(plan);
  }
  return { prs, issues: [...issues.entries()].map(([category, items]) => ({ category, items })) };
}
var PR_CATEGORIES;
var init_plan = __esm({
  "src/engine/fixes/plan.ts"() {
    "use strict";
    init_scan();
    init_source();
    init_js_ast();
    init_assist_guard();
    init_registry();
    init_validate();
    PR_CATEGORIES = ["tls", "pq-kex", "weak-hash", "weak-cipher", "randomness", "jwt", "rsa-key-size"];
  }
});

// src/engine/fixes/text.ts
function parseMarker(body) {
  const m = body?.match(/<!-- keytate-fix:category=([\w-]+) fingerprints=([\w,]*) -->/);
  return m ? { category: m[1], fingerprints: m[2].split(",").filter(Boolean) } : null;
}
function prTitle(category) {
  return `Keytate Fix: ${CATEGORY[category].title}`;
}
function migrationSection(migrations) {
  return [
    `## Data migration (read before merging)`,
    ``,
    `> [!IMPORTANT]`,
    `> This PR changes a stored format: how data is encrypted, signed, hashed or keyed. Existing data keeps working through the compatibility path below. Nothing is re-written in bulk and nothing is deleted.`,
    ...migrations.flatMap((m) => [
      ``,
      `### ${m.subject}`,
      ``,
      `**Existing data affected:** ${m.affected}`,
      ``,
      `**Compatibility path:** ${m.compat}`,
      ``,
      `**How to verify:**`,
      ...m.verify.map((v) => `- ${v}`),
      ``,
      `**When the legacy path can be removed:** ${m.removeLegacyWhen}`
    ]),
    ``
  ];
}
function prBody(opts) {
  const { category, findings } = opts;
  const info = CATEGORY[category];
  const ctx = [...new Set(findings.flatMap((f) => f.contexts))];
  const maxScore = Math.max(...findings.map((f) => f.score));
  const top = [...findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))[0];
  const changes = opts.changes.map((c) => ({ ...c, before: maskBlock(c.before), after: maskBlock(c.after) }));
  const single = changes.filter((c) => !c.before.includes("\n") && !c.after.includes("\n"));
  const multi = changes.filter((c) => c.before.includes("\n") || c.after.includes("\n"));
  const rows = single.map((c) => `| \`${c.file}\` | ${c.line} | ${c.before ? `\`${esc(c.before)}\`` : "(new line)"} | \`${esc(c.after)}\` |`);
  const blocks = multi.flatMap((c) => [``, `**\`${c.file}\` line ${c.line}${c.label ? `, ${c.label}` : ""}**`, "```diff", ...c.before ? c.before.split("\n").map((l) => `-${l}`) : [], ...c.after.split("\n").map((l) => `+${l}`), "```"]);
  const migrations = opts.migrations ?? [];
  return [
    ...opts.formatChanging || migrations.length ? migrationSection(migrations) : [`> **Drop-in fix.** This changes configuration or values created from now on. No stored data is read differently, so there is nothing to migrate.`, ``],
    `## What this fixes`,
    info.summary,
    ``,
    `**Risk:** ${TIER_LABEL[worst(findings)]}, highest risk score ${maxScore}/100${ctx.length ? `, in code that touches ${ctx.join(", ")}` : ""}.`,
    ``,
    `> ${top.detail}`,
    ``,
    `## What changed`,
    ...rows.length ? [`| File | Line | Before | After |`, `| --- | --- | --- | --- |`, ...rows] : [],
    ...blocks,
    ...opts.notes.length ? [``, `## Before you merge`, ...[...new Set(opts.notes)].map((n) => `- ${n}`)] : [],
    ``,
    `## How to verify`,
    ...info.verify.map((v) => `- ${v}`),
    `- This repo's CI runs on this PR. Keytate Fix adds a \`keytate-fix: ci-passed\` or \`keytate-fix: ci-failed\` label and a comment when it finishes.`,
    ``,
    `## Checked before this PR was opened`,
    ...opts.validations.map(({ file, v }) => `- \`${file}\`: ${v.method} ${v.ok ? "passed" : v.unavailable ? "not available, relying on CI" : "failed"}`),
    `- Re-scanned every changed file: the findings below no longer fire.`,
    ...opts.assisted.length ? [`- ${opts.assisted.map((f) => `\`${f}\``).join(", ")}: the deterministic template did not match, so the rewrite was drafted by Claude under the constraints above and kept only because it passed the same checks plus a check that no unrelated code changed.`] : [],
    ``,
    `## Findings resolved`,
    ...findings.map((f) => `- **${f.severity}** ${f.title} (\`${f.file}:${f.line}\`)`),
    ``,
    `---`,
    `Opened by Keytate Fix. Pull requests are never merged automatically.`,
    MARKER(category, findings.map((f) => f.fingerprint).sort())
  ].join("\n");
}
function issueTitle(category) {
  return `Keytate Fix: ${CATEGORY[category].title} (needs a human)`;
}
function issueBody(opts) {
  const { category, items } = opts;
  return [
    `Keytate Fix found these issues in the **${category}** category but could not fix them safely in a pull request. Each one says why and what to do.`,
    ``,
    ...items.flatMap(({ finding: f, reason }) => [
      `### ${f.title}`,
      `[\`${f.file}:${f.line}\`](${opts.repoUrl}/blob/${opts.sha}/${f.file}#L${f.line}) \xB7 ${TIER_LABEL[f.tier]} \xB7 ${f.severity} \xB7 risk ${f.score}/100${f.contexts.length ? ` \xB7 touches ${f.contexts.join(", ")}` : ""}`,
      ``,
      f.detail,
      ``,
      `**Why this is not an automatic PR:** ${reason}`,
      ``
    ]),
    `---`,
    `Opened by Keytate Fix. This issue is updated on every scan.`,
    MARKER(`issue-${category}`, items.map((i) => i.finding.fingerprint).sort())
  ].join("\n");
}
var CATEGORY, esc, worst, MARKER;
var init_text = __esm({
  "src/engine/fixes/text.ts"() {
    "use strict";
    init_types();
    init_source();
    CATEGORY = {
      tls: {
        title: "Require TLS 1.2+ and drop weak cipher suites",
        short: "Require TLS 1.2 or later",
        blurb: "Old TLS versions and weak cipher suites were allowed. This raises the floor to TLS 1.2 with modern suites.",
        summary: "TLS settings in this repo allowed protocol versions or cipher suites with known practical attacks. This PR raises the floor to TLS 1.2 and keeps only modern AEAD suites.",
        verify: ["Deploy to staging and connect with a current browser.", "`openssl s_client -connect HOST:443 -tls1_1` should now fail, and `-tls1_2` should succeed.", "Run the free check at https://keytate.com against the staging hostname."]
      },
      "pq-kex": {
        title: "Turn on hybrid post-quantum key exchange (X25519MLKEM768)",
        short: "Turn on post-quantum key exchange",
        blurb: "Key exchange was pinned to classical curves. This lets the hybrid X25519MLKEM768 group negotiate.",
        summary: "The TLS key exchange was pinned to classical curves only. Traffic recorded today can be decrypted once a large quantum computer exists. This PR lets the hybrid ML-KEM group negotiate wherever the platform supports it, keeping classical curves as a fallback.",
        verify: ["Deploy to staging, then run `openssl s_client -connect HOST:443 -groups X25519MLKEM768` with OpenSSL 3.5+; the handshake should complete.", "Chrome and Firefox show X25519MLKEM768 under Security > Connection in DevTools.", "Run the free check at https://keytate.com against the staging hostname."]
      },
      "weak-hash": {
        title: "Replace MD5 and SHA-1 used for security with SHA-256",
        short: "Replace MD5 and SHA-1",
        blurb: "Signatures move to SHA-256 with a v2: prefix. Old signatures keep verifying.",
        summary: "MD5 and SHA-1 have practical collision attacks. Where this code both creates and checks a signature or digest, new values switch to SHA-256 with a v2: prefix and old values keep verifying through the legacy check. Fresh tokens built from time or randomness simply switch to SHA-256. Digests that are looked up elsewhere are left alone and opened as an issue.",
        verify: ["Run the test suite.", "Create and verify one token or signature end to end in staging.", "Check that nothing stores digests in a fixed-width column sized for the old length."]
      },
      "weak-cipher": {
        title: "Move legacy encryption to AES-GCM",
        short: "Move encryption to AES-GCM",
        blurb: "New writes use AES-GCM with a version marker. Old values still decrypt through the legacy path.",
        summary: "Encryption here used ECB mode, a retired cipher, or Node's crypto.createCipher (no IV, MD5 key derivation, removed in Node 22). New writes use AES-GCM with a random IV and an authentication tag, marked with a version prefix; reads detect the version and fall back to an unchanged copy of the old decrypt code for existing data. Node's createCipher helpers also move to a 256-bit derived key; elsewhere the existing AES key is kept.",
        verify: ["Run the test suite: round-trip encryption should pass.", 'Follow the checks in "Data migration" above with a value stored before this change.']
      },
      randomness: {
        title: "Generate tokens with a cryptographically secure RNG",
        short: "Use a secure random generator",
        blurb: "Tokens came from a predictable generator. They now come from the operating system.",
        summary: "Tokens and secrets were built from a predictable random number generator. This PR draws them from the operating system's secure generator instead.",
        verify: ["Run the test suite.", "Generate a token in staging and check its length against any validators or column sizes."]
      },
      jwt: {
        title: "Pin JWT algorithms and reject alg none",
        short: "Pin the JWT algorithm",
        blurb: "Verification trusted the algorithm in the token header. It now accepts only the one the app signs with.",
        summary: "JWT verification trusted the algorithm named in the token header, or accepted unsigned tokens. This PR pins the one algorithm the app signs with.",
        verify: ["Run the test suite.", "Log in on staging and call an authenticated endpoint.", "A token re-signed with alg none or a different algorithm should now be rejected."]
      },
      "rsa-key-size": {
        title: "Generate RSA keys at 3072 bits",
        short: "Generate 3072-bit RSA keys",
        blurb: "New keys were under 2048 bits. New keys are now 3072 bits; existing keys are untouched.",
        summary: "New RSA keys were generated below 2048 bits, under every current standard. This PR raises newly generated keys to 3072 bits (NIST's 128-bit security level). Existing keys are never touched; rotate them alongside the new ones.",
        verify: ["Run the test suite.", "Rotate any keys already issued at the old size."]
      },
      asymmetric: {
        title: "Quantum-vulnerable asymmetric cryptography",
        short: "Quantum-vulnerable keys",
        blurb: "RSA and elliptic-curve inventory.",
        summary: "RSA and elliptic-curve inventory.",
        verify: []
      },
      dependency: {
        title: "Crypto libraries with known issues",
        short: "Crypto libraries with known issues",
        blurb: "Lockfiles pin crypto libraries with published issues.",
        summary: "Lockfiles pin cryptography libraries with published vulnerabilities or no post-quantum path.",
        verify: []
      }
    };
    esc = (s) => s.replace(/\|/g, "\\|").replace(/`/g, "'").slice(0, 160);
    worst = (fs) => TIERS.find((t) => fs.some((f) => f.tier === t));
    MARKER = (category, fps) => `<!-- keytate-fix:category=${category} fingerprints=${fps.join(",")} -->`;
  }
});

// src/config/rubric.ts
var REPO_RUBRIC;
var init_rubric = __esm({
  "src/config/rubric.ts"() {
    "use strict";
    REPO_RUBRIC = {
      base: {
        clean: { grade: "A", reason: "No broken or exposed cryptography, and post-quantum key exchange is not blocked anywhere it is configured" },
        pqGap: { grade: "B", reason: "Only quantum exposure: classical key exchange is pinned where hybrid post-quantum is available" },
        exposed: { grade: "C", reason: "Implementation weaknesses an attacker (or an AI-assisted one) can find and exploit" },
        broken: { grade: "D", reason: "Cryptography that is broken today" }
      },
      /** Any critical broken finding is an F regardless of everything else. */
      fail: "A critical, exploitable-today finding (forgeable tokens, passwords in a fast hash, or similar)",
      /** Each additional category with broken or exposed findings takes one letter off. */
      floor: "D",
      meaning: {
        A: "Meets current NIST and NSA guidance for everything this scan checks.",
        B: "No broken cryptography. Post-quantum key exchange is switched off somewhere it could be on.",
        C: "Weaknesses in how cryptography is used. Not broken outright, but findable.",
        D: "Cryptography in this repo is broken today.",
        F: "At least one finding lets an attacker forge, decrypt or log in today."
      }
    };
  }
});

// src/design/tokens.ts
var GRADES;
var init_tokens = __esm({
  "src/design/tokens.ts"() {
    "use strict";
    GRADES = ["A", "B", "C", "D", "F"];
  }
});

// src/engine/grade.ts
function gradeRepo(findings) {
  const live = findings.filter(graded);
  const counts = Object.fromEntries(TIERS.map((t) => [t, live.filter((f) => f.tier === t).length]));
  const critical = live.some((f) => f.tier === "broken" && f.severity === "critical");
  const base = counts.broken ? REPO_RUBRIC.base.broken : counts.exposed ? REPO_RUBRIC.base.exposed : counts.quantum ? REPO_RUBRIC.base.pqGap : REPO_RUBRIC.base.clean;
  const worstTier = counts.broken ? "broken" : counts.exposed ? "exposed" : null;
  const cats = [...new Set(live.filter((f) => f.tier === "broken" || f.tier === "exposed").map((f) => f.category))];
  const deductions = worstTier ? cats.slice(1) : [];
  let grade = "F";
  if (!critical) {
    const start = GRADES.indexOf(base.grade);
    const floor = GRADES.indexOf(REPO_RUBRIC.floor);
    grade = GRADES[Math.max(start, Math.min(floor, start + deductions.length))];
  }
  return { grade, base, deductions, failReason: critical ? REPO_RUBRIC.fail : null, counts };
}
var graded;
var init_grade = __esm({
  "src/engine/grade.ts"() {
    "use strict";
    init_rubric();
    init_tokens();
    init_types();
    graded = (f) => f.severity !== "info" && !(f.tier === "quantum" && f.category === "asymmetric");
  }
});

// src/github/client.ts
var client_exports = {};
__export(client_exports, {
  GitHub: () => GitHub,
  GitHubError: () => GitHubError
});
var GitHubError, API, UA, sleep, GitHub;
var init_client = __esm({
  "src/github/client.ts"() {
    "use strict";
    GitHubError = class extends Error {
      constructor(status, method, path, message) {
        super(`GitHub ${method} ${path} -> ${status}: ${message}`);
        this.status = status;
        this.method = method;
        this.path = path;
      }
    };
    API = "https://api.github.com";
    UA = "keytate-fix";
    sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    GitHub = class {
      /** `signal` cancels every request (the job deadline); each request also has its own timeout. */
      constructor(token, signal) {
        this.token = token;
        this.signal = signal;
      }
      async request(method, path, body, opts = {}) {
        for (let attempt = 0; ; attempt++) {
          if (this.signal?.aborted) throw new GitHubError(0, method, path, "job deadline reached");
          let res;
          try {
            const timeout = AbortSignal.timeout(opts.timeoutMs ?? 3e4);
            res = await fetch(`${API}${path}`, {
              signal: this.signal ? AbortSignal.any([this.signal, timeout]) : timeout,
              method,
              headers: {
                authorization: `Bearer ${await this.token()}`,
                accept: opts.accept ?? "application/vnd.github+json",
                "x-github-api-version": "2022-11-28",
                "user-agent": UA,
                ...body !== void 0 ? { "content-type": "application/json" } : {}
              },
              body: body !== void 0 ? JSON.stringify(body) : void 0,
              redirect: "follow"
            });
          } catch (e) {
            if (attempt < 4 && !this.signal?.aborted) {
              await sleep(1e3 * 2 ** attempt);
              continue;
            }
            throw new GitHubError(0, method, path, `network error: ${e.message}`);
          }
          if (res.ok) {
            if (opts.raw) return res;
            if (res.status === 204) return void 0;
            return await res.json();
          }
          const retryAfter = Number(res.headers.get("retry-after") ?? 0);
          const remaining = res.headers.get("x-ratelimit-remaining");
          const reset = Number(res.headers.get("x-ratelimit-reset") ?? 0);
          const secondary = res.status === 403 && (retryAfter > 0 || remaining === "0");
          if ((res.status >= 500 || res.status === 429 || secondary) && attempt < 4) {
            const wait = retryAfter ? retryAfter * 1e3 : remaining === "0" && reset ? Math.max(1e3, reset * 1e3 - Date.now()) : 1e3 * 2 ** attempt;
            if (wait > 6e4) throw new GitHubError(res.status, method, path, "rate limited");
            await sleep(wait);
            continue;
          }
          let message = res.statusText;
          try {
            const j = await res.json();
            if (j.message) message = j.message.slice(0, 200);
          } catch {
          }
          throw new GitHubError(res.status, method, path, message);
        }
      }
      get = (path) => this.request("GET", path);
      post = (path, body) => this.request("POST", path, body);
      patch = (path, body) => this.request("PATCH", path, body);
      /** All pages of a list endpoint (max 10 pages). */
      async paginate(path, key) {
        const out = [];
        for (let page = 1; page <= 10; page++) {
          const sep3 = path.includes("?") ? "&" : "?";
          const res = await this.get(`${path}${sep3}per_page=100&page=${page}`);
          const items = key ? res[key] : res;
          out.push(...items);
          if (items.length < 100) break;
        }
        return out;
      }
    };
  }
});

// src/engine/isolate.ts
import { Worker } from "node:worker_threads";
function runEngine(input, opts = {}) {
  const ms = opts.timeoutMs ?? ENGINE_LIMITS.timeoutMs;
  const worker = new Worker(new URL("./isolate-worker.ts", import.meta.url), { workerData: input, resourceLimits: { maxOldGenerationSizeMb: ENGINE_LIMITS.maxOldGenerationSizeMb } });
  let current = null;
  return new Promise((resolve3, reject) => {
    let settled = false;
    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", onAbort);
      void worker.terminate();
      if (err) reject(err);
      else resolve3(result);
    };
    const timer = setTimeout(() => finish(new EngineTimeoutError(current?.stage ?? null, current?.path ?? null, ms)), ms);
    const onAbort = () => finish(new Error("job deadline reached"));
    if (opts.signal?.aborted) return onAbort();
    opts.signal?.addEventListener("abort", onAbort);
    worker.on("message", (m) => {
      if (m.type === "file") current = { stage: m.stage, path: m.path };
      else if (m.type === "done") finish(null, m.result);
      else if (m.type === "error") finish(new Error(m.message));
    });
    worker.on("error", (raw) => {
      const e = raw instanceof Error ? raw : new Error(String(raw));
      const oom = e.code === "ERR_WORKER_OUT_OF_MEMORY" || /heap/i.test(e.message);
      finish(oom ? new Error(`scan ran out of memory${current ? ` while checking ${current.path}` : ""}; nothing was changed`) : e);
    });
    worker.on("exit", (code2) => finish(new Error(`scan thread exited (${code2})`)));
  });
}
var ENGINE_LIMITS, EngineTimeoutError;
var init_isolate = __esm({
  "src/engine/isolate.ts"() {
    "use strict";
    ENGINE_LIMITS = { timeoutMs: 5 * 6e4, maxOldGenerationSizeMb: 768 };
    EngineTimeoutError = class extends Error {
      constructor(stage, file, ms) {
        super(`scan stopped after ${Math.round(ms / 1e3)} s${file ? ` while ${stage === "plan" ? "fixing" : "checking"} ${file}` : ""}; nothing was changed`);
        this.stage = stage;
        this.file = file;
        this.ms = ms;
      }
    };
  }
});

// src/github/extract.ts
import { mkdir, open } from "node:fs/promises";
import { dirname as dirname2, posix as posix3, resolve, sep as sep2 } from "node:path";
import { createGunzip } from "node:zlib";
function cstring(buf, start, len) {
  const end = buf.indexOf(0, start);
  return buf.toString("utf8", start, end === -1 || end > start + len ? start + len : end);
}
function octal(buf, start, len) {
  if (buf[start] & 128) {
    let v = 0;
    for (let i = start + 1; i < start + len; i++) v = v * 256 + buf[i];
    return v;
  }
  const s = cstring(buf, start, len).trim();
  return s ? parseInt(s, 8) : 0;
}
function paxRecords(data) {
  const out = {};
  let i = 0;
  while (i < data.length) {
    const sp = data.indexOf(32, i);
    if (sp < 0) break;
    const len = parseInt(data.toString("utf8", i, sp), 10);
    if (!len || len < 0 || i + len > data.length) break;
    const rec = data.toString("utf8", sp + 1, i + len - 1);
    const eq = rec.indexOf("=");
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    i += len;
  }
  return out;
}
function safeRelative(name, stripComponents = 1) {
  if (!name || name.includes("\0") || name.startsWith("/") || /^[A-Za-z]:/.test(name)) return null;
  const parts = name.split("/").filter((p) => p !== "" && p !== ".");
  if (parts.some((p) => p === "..")) return null;
  const rest = parts.slice(stripComponents);
  if (!rest.length) return null;
  const rel = posix3.normalize(rest.join("/"));
  return rel.startsWith("../") || rel === ".." ? null : rel;
}
async function extractTarGz(source, dest, keep, opts = {}) {
  const L = { ...EXTRACT_LIMITS, ...opts.limits };
  const root = resolve(dest);
  const gunzip = createGunzip();
  source.on("error", (e) => gunzip.destroy(e));
  gunzip.on("error", () => void 0);
  source.pipe(gunzip);
  await mkdir(root, { recursive: true, mode: 448 });
  const stats = { entries: 0, written: 0, files: 0, skipped: { links: 0, unsafe: 0, unneeded: 0, tooLarge: 0 } };
  let buf = Buffer.alloc(0);
  let decompressed = 0;
  let zeroBlocks = 0;
  let pax = {};
  let longName = null;
  let remaining = 0;
  let padding = 0;
  let sink = null;
  const current = () => sink;
  const made = /* @__PURE__ */ new Set();
  const finishEntry = async () => {
    if (sink?.kind === "file") await sink.fh.close();
    if (sink?.kind === "meta") {
      const data = Buffer.concat(sink.chunks);
      if (sink.type === "x") pax = paxRecords(data);
      else if (sink.type === "L") longName = data.toString("utf8").replace(/\0+$/, "");
    }
    sink = null;
  };
  const startEntry = async (header) => {
    stats.entries++;
    if (stats.entries > L.maxEntries) throw new ArchiveLimitError(`archive has more than ${L.maxEntries} entries`);
    const type = String.fromCharCode(header[156] || 48);
    let size = octal(header, 124, 12);
    if (pax.size) size = Number(pax.size) || 0;
    const prefix2 = cstring(header, 345, 155);
    const name = pax.path ?? longName ?? (prefix2 ? `${prefix2}/${cstring(header, 0, 100)}` : cstring(header, 0, 100));
    if (type !== "x" && type !== "g" && type !== "L") {
      pax = {};
      longName = null;
    }
    remaining = size;
    padding = (BLOCK - size % BLOCK) % BLOCK;
    if (type === "x" || type === "g" || type === "L") {
      if (size > 1024 * 1024) throw new ArchiveLimitError("archive metadata entry is too large");
      sink = { kind: "meta", type, chunks: [] };
      return;
    }
    if (type !== "0" && type !== "\0" && type !== "7") {
      if (type === "1" || type === "2") stats.skipped.links++;
      sink = { kind: "skip" };
      return;
    }
    const rel = safeRelative(name);
    if (!rel) {
      stats.skipped.unsafe++;
      sink = { kind: "skip" };
      return;
    }
    const allowed = keep(rel);
    if (allowed === null) {
      stats.skipped.unneeded++;
      sink = { kind: "skip" };
      return;
    }
    if (size > allowed) {
      stats.skipped.tooLarge++;
      sink = { kind: "skip" };
      return;
    }
    const target = resolve(root, rel);
    if (!target.startsWith(root + sep2) || made.has(target)) {
      stats.skipped.unsafe++;
      sink = { kind: "skip" };
      return;
    }
    if (stats.written + size > L.maxWrittenBytes) throw new ArchiveLimitError("repository files to scan exceed the size limit");
    await mkdir(dirname2(target), { recursive: true, mode: 448 });
    const fh = await open(target, "wx", 384);
    made.add(target);
    stats.files++;
    sink = { kind: "file", fh, allowed };
  };
  try {
    for await (const chunk of gunzip) {
      if (opts.signal?.aborted) throw new ArchiveLimitError("archive download timed out");
      decompressed += chunk.length;
      if (decompressed > L.maxDecompressedBytes) throw new ArchiveLimitError("archive expands beyond the size limit");
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
      let off = 0;
      for (; ; ) {
        if (remaining > 0) {
          const take = Math.min(remaining, buf.length - off);
          if (take <= 0) break;
          const part = buf.subarray(off, off + take);
          const s = current();
          if (s?.kind === "file") {
            await s.fh.write(part);
            stats.written += part.length;
          } else if (s?.kind === "meta") s.chunks.push(Buffer.from(part));
          remaining -= take;
          off += take;
          if (remaining > 0) break;
        }
        if (padding > 0) {
          const take = Math.min(padding, buf.length - off);
          padding -= take;
          off += take;
          if (padding > 0) break;
        }
        if (current() && remaining === 0 && padding === 0) await finishEntry();
        if (buf.length - off < BLOCK) break;
        const header = buf.subarray(off, off + BLOCK);
        off += BLOCK;
        if (header.every((b) => b === 0)) {
          if (++zeroBlocks >= 2) {
            gunzip.destroy();
            return stats;
          }
          continue;
        }
        zeroBlocks = 0;
        if (!verifyChecksum(header)) throw new ArchiveLimitError("archive header checksum mismatch");
        await startEntry(header);
        if (remaining === 0 && padding === 0) await finishEntry();
      }
      buf = off < buf.length ? Buffer.from(buf.subarray(off)) : Buffer.alloc(0);
    }
    await finishEntry();
    return stats;
  } finally {
    const s = current();
    if (s?.kind === "file") await s.fh.close().catch(() => void 0);
    gunzip.destroy();
  }
}
function verifyChecksum(h) {
  const stored = octal(h, 148, 8);
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
  return sum === stored;
}
var EXTRACT_LIMITS, ArchiveLimitError, BLOCK;
var init_extract = __esm({
  "src/github/extract.ts"() {
    "use strict";
    EXTRACT_LIMITS = {
      maxEntries: 2e5,
      /** Decompressed tar stream, including skipped entries. */
      maxDecompressedBytes: 2 * 1024 * 1024 * 1024,
      /** Bytes actually written to disk. */
      maxWrittenBytes: 200 * 1024 * 1024
    };
    ArchiveLimitError = class extends Error {
    };
    BLOCK = 512;
  }
});

// src/github/ops.ts
import { posix as posix4 } from "node:path";
import { Readable, Transform } from "node:stream";
async function branchSha(gh, full, branch) {
  const r = await gh.get(`/repos/${full}/git/ref/heads/${encodeURIComponent(branch)}`);
  return r.object.sha;
}
function limitBytes(source, max) {
  let bytes = 0;
  return source.pipe(
    new Transform({
      transform(chunk, _enc, cb) {
        bytes += chunk.length;
        cb(bytes > max ? new ArchiveLimitError("repository archive exceeds the size limit") : null, chunk);
      }
    })
  );
}
async function downloadTree(gh, full, sha, dest, signal) {
  const res = await gh.request("GET", `/repos/${full}/tarball/${sha}`, void 0, { raw: true, accept: "application/vnd.github+json", timeoutMs: 5 * 6e4 });
  return extractTarGz(limitBytes(Readable.fromWeb(res.body), MAX_TARBALL_BYTES), dest, scanBudget, { signal });
}
async function modes(gh, full, sha, paths) {
  const out = /* @__PURE__ */ new Map();
  for (const dir of new Set(paths.map((p) => posix4.dirname(p)))) {
    const treeish = dir === "." ? sha : `${sha}:${dir}`;
    try {
      const t = await gh.get(`/repos/${full}/git/trees/${encodeURIComponent(treeish)}`);
      for (const e of t.tree) out.set(dir === "." ? e.path : `${dir}/${e.path}`, e.mode);
    } catch {
    }
  }
  return out;
}
async function commitFiles(gh, full, baseSha, files, message) {
  const base = await gh.get(`/repos/${full}/git/commits/${baseSha}`);
  const m = await modes(gh, full, baseSha, files.map((f) => f.path));
  const tree = [];
  for (const f of files) {
    const blob = await gh.post(`/repos/${full}/git/blobs`, { content: Buffer.from(f.content, "utf8").toString("base64"), encoding: "base64" });
    const mode = m.get(f.path);
    tree.push({ path: f.path, mode: mode === "100755" ? "100755" : "100644", type: "blob", sha: blob.sha });
  }
  const t = await gh.post(`/repos/${full}/git/trees`, { base_tree: base.tree.sha, tree });
  const c = await gh.post(`/repos/${full}/git/commits`, { message, tree: t.sha, parents: [baseSha] });
  return c.sha;
}
async function upsertPr(gh, repo, baseSha, plan) {
  const full = repo.full_name;
  const owner = full.split("/")[0];
  const branch = `keytate-fix/${plan.category}`;
  const fingerprints = plan.findings.map((f) => f.fingerprint).sort();
  const body = prBody({ category: plan.category, findings: plan.findings, changes: plan.changes, notes: plan.notes, validations: plan.validations, assisted: plan.assisted, migrations: plan.migrations, formatChanging: plan.formatChanging });
  const title = prTitle(plan.category);
  const pulls = await gh.get(`/repos/${full}/pulls?state=all&head=${encodeURIComponent(`${owner}:${branch}`)}&per_page=20`);
  const open2 = pulls.find((p) => p.state === "open");
  const declined = pulls.find((p) => p.state === "closed" && !p.merged_at && sameSet(parseMarker(p.body)?.fingerprints ?? [], fingerprints));
  if (declined && !open2) return { category: plan.category, action: "skipped", reason: `PR #${declined.number} for these findings was closed without merging`, fingerprints };
  if (open2) {
    const marker = parseMarker(open2.body);
    if (marker && sameSet(marker.fingerprints, fingerprints) && open2.base.sha === baseSha) {
      if ((open2.body ?? "") !== body || open2.title !== title) await gh.patch(`/repos/${full}/pulls/${open2.number}`, { title, body });
      return { category: plan.category, action: "unchanged", number: open2.number, url: open2.html_url, headSha: open2.head.sha, fingerprints };
    }
    const head = await gh.get(`/repos/${full}/commits/${open2.head.sha}`);
    if (!head.commit.message.includes(`${TRAILER}: ${plan.category}`)) {
      return { category: plan.category, action: "skipped", number: open2.number, url: open2.html_url, reason: "the PR branch has commits that Keytate Fix did not make", fingerprints };
    }
  }
  const message = `${title}

${CATEGORY[plan.category].summary}

${TRAILER}: ${plan.category}`;
  const sha = await commitFiles(gh, full, baseSha, plan.files, message);
  try {
    await gh.post(`/repos/${full}/git/refs`, { ref: `refs/heads/${branch}`, sha });
  } catch (e) {
    if (!(e instanceof GitHubError && e.status === 422)) throw e;
    const cur = await gh.get(`/repos/${full}/git/ref/heads/${encodeURIComponent(branch)}`);
    const head = await gh.get(`/repos/${full}/commits/${cur.object.sha}`);
    if (!head.commit.message.includes(`${TRAILER}: ${plan.category}`)) return { category: plan.category, action: "skipped", reason: `branch ${branch} exists with commits Keytate Fix did not make`, fingerprints };
    await gh.patch(`/repos/${full}/git/refs/heads/${encodeURIComponent(branch)}`, { sha, force: true });
  }
  if (open2) {
    await gh.patch(`/repos/${full}/pulls/${open2.number}`, { title, body });
    await setCiLabel(gh, full, open2.number, null);
    return { category: plan.category, action: "updated", number: open2.number, url: open2.html_url, headSha: sha, fingerprints };
  }
  const pr = await gh.post(`/repos/${full}/pulls`, { title, body, head: branch, base: repo.default_branch, maintainer_can_modify: true });
  await gh.post(`/repos/${full}/issues/${pr.number}/labels`, { labels: [LABEL] }).catch(() => void 0);
  return { category: plan.category, action: "created", number: pr.number, url: pr.html_url, headSha: sha, fingerprints };
}
async function syncIssues(gh, repo, sha, plans) {
  const full = repo.full_name;
  const existing = (await gh.paginate(`/repos/${full}/issues?state=open&labels=${encodeURIComponent(LABEL)}`)).filter((i) => !i.pull_request);
  const out = [];
  const wanted = /* @__PURE__ */ new Set();
  for (const plan of plans) {
    const title = issueTitle(plan.category);
    wanted.add(title);
    const body = issueBody({ category: plan.category, items: plan.items, repoUrl: repo.html_url, sha });
    const found = existing.find((i) => i.title === title);
    const fps = plan.items.map((i) => i.finding.fingerprint).sort();
    if (found) {
      if (sameSet(parseMarker(found.body)?.fingerprints ?? [], fps)) {
        out.push({ category: plan.category, action: "unchanged", number: found.number, url: found.html_url });
        continue;
      }
      await gh.patch(`/repos/${full}/issues/${found.number}`, { body });
      out.push({ category: plan.category, action: "updated", number: found.number, url: found.html_url });
    } else {
      const i = await gh.post(`/repos/${full}/issues`, { title, body, labels: [LABEL] });
      out.push({ category: plan.category, action: "created", number: i.number, url: i.html_url });
    }
  }
  for (const i of existing) {
    if (wanted.has(i.title) || !parseMarker(i.body)?.category.startsWith("issue-")) continue;
    await gh.post(`/repos/${full}/issues/${i.number}/comments`, { body: "Keytate Fix no longer finds these issues on the default branch. Closing." });
    await gh.patch(`/repos/${full}/issues/${i.number}`, { state: "closed", state_reason: "completed" });
    out.push({ category: parseMarker(i.body).category.replace(/^issue-/, ""), action: "closed", number: i.number, url: i.html_url });
  }
  return out;
}
async function setCiLabel(gh, full, number, state) {
  for (const [k, label] of Object.entries(CI_LABELS)) {
    if (k === state) continue;
    await gh.request("DELETE", `/repos/${full}/issues/${number}/labels/${encodeURIComponent(label)}`).catch(() => void 0);
  }
  if (state) await gh.post(`/repos/${full}/issues/${number}/labels`, { labels: [CI_LABELS[state]] });
}
var LABEL, CI_LABELS, MAX_TARBALL_BYTES, TRAILER, getRepo, sameSet;
var init_ops = __esm({
  "src/github/ops.ts"() {
    "use strict";
    init_extract();
    init_files();
    init_text();
    init_client();
    LABEL = "keytate-fix";
    CI_LABELS = { passed: "keytate-fix: ci-passed", failed: "keytate-fix: ci-failed", none: "keytate-fix: no-ci" };
    MAX_TARBALL_BYTES = 200 * 1024 * 1024;
    TRAILER = "Keytate-Fix-Category";
    getRepo = (gh, full) => gh.get(`/repos/${full}`);
    sameSet = (a, b) => a.length === b.length && [...a].sort().every((v, i) => v === [...b].sort()[i]);
  }
});

// src/pipeline.ts
var pipeline_exports = {};
__export(pipeline_exports, {
  MAX_REPO_KB: () => MAX_REPO_KB,
  runRepo: () => runRepo
});
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join as join2 } from "node:path";
async function runRepo(opts) {
  const log = opts.log ?? (() => {
  });
  const repo = opts.repo ?? await getRepo(opts.gh, opts.fullName);
  if (repo.archived) throw new Error("repository is archived");
  if (repo.size > MAX_REPO_KB) throw new Error(`repository is ${Math.round(repo.size / 1024)} MB; the limit is ${MAX_REPO_KB / 1024} MB`);
  const sha = await branchSha(opts.gh, repo.full_name, repo.default_branch);
  const root = await mkdtemp(join2(tmpdir(), "kf-"));
  try {
    const dir = join2(root, "src");
    const extracted = await downloadTree(opts.gh, repo.full_name, sha, dir, opts.signal);
    log("download.done", { repo: repo.id, files: extracted.files, bytes: extracted.written, skipped_links: extracted.skipped.links, skipped_unsafe: extracted.skipped.unsafe });
    if (opts.signal?.aborted) throw new Error("job deadline reached");
    const engine = opts.inlineEngine ? await (async () => {
      const scan2 = await scanRepo(dir);
      return { scan: scan2, plan: opts.allowFixes ? await planFixes(scan2, { allowPrs: true, signal: opts.signal }) : null };
    })() : await runEngine({ dir, allowFixes: opts.allowFixes, assist: Boolean(opts.assist) }, { signal: opts.signal, timeoutMs: opts.engineTimeoutMs });
    const scan = engine.scan;
    const grade = gradeRepo(scan.findings);
    const cbom = buildCbom({ repo: repo.full_name, commit: sha, findings: scan.findings, dependencies: scan.facts.dependencies });
    log("scan.done", { repo: repo.id, findings: scan.findings.length, files: scan.filesScanned, grade: grade.grade });
    const prs = [];
    let issues = [];
    const fixErrors = [];
    if (opts.allowFixes) {
      const plan = engine.plan;
      for (const p of plan.prs) {
        try {
          const r = await upsertPr(opts.gh, repo, sha, p);
          prs.push({ ...r, detail: prDetail(p) });
          log("pr", { repo: repo.id, category: p.category, action: r.action, number: r.number ?? 0 });
        } catch (e) {
          fixErrors.push(`${p.category}: ${e.message}`);
          log("pr.error", { repo: repo.id, category: p.category });
        }
      }
      try {
        issues = await syncIssues(opts.gh, repo, sha, plan.issues);
      } catch (e) {
        fixErrors.push(`issues: ${e.message}`);
      }
    }
    return { repo, sha, findings: scan.findings, grade, cbom, filesScanned: scan.filesScanned, prs, issues, fixErrors };
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
var MAX_REPO_KB;
var init_pipeline = __esm({
  "src/pipeline.ts"() {
    "use strict";
    init_cbom();
    init_plan();
    init_scan();
    init_isolate();
    init_grade();
    init_ops();
    MAX_REPO_KB = 500 * 1024;
  }
});

// src/cli/main.ts
init_cbom();
init_plan();
init_text();
init_grade();
init_scan();
init_types();
init_rubric();
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname as dirname3, join as join3, resolve as resolve2 } from "node:path";

// src/cli/license.ts
import { createPublicKey, verify } from "node:crypto";
var LICENSE_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAU2/xidplpX9wemz8shFVs7N5osP93JvuRQ1ZIQY/pFE=
-----END PUBLIC KEY-----
`;
var PREFIX = "KFX1";
var b64url = (s) => Buffer.from(s, "base64url");
function parseLicense(key) {
  const parts = key.trim().split(".");
  if (parts.length !== 3 || parts[0] !== PREFIX || !/^[A-Za-z0-9_-]+$/.test(parts[1]) || !/^[A-Za-z0-9_-]+$/.test(parts[2])) return null;
  try {
    const payload = JSON.parse(b64url(parts[1]).toString("utf8"));
    return { payload, signed: `${parts[0]}.${parts[1]}`, signature: b64url(parts[2]) };
  } catch {
    return null;
  }
}
function verifyLicense(key, need, owner, opts = {}) {
  if (!key) return { ok: false, reason: `"${need}" needs a license key (KEYTATE_FIX_LICENSE or --license). Scanning and the CBOM are free.` };
  const parsed = parseLicense(key);
  if (!parsed) return { ok: false, reason: "The license key is not in KFX1.<payload>.<signature> form." };
  const pub = createPublicKey(opts.publicKey ?? LICENSE_PUBLIC_KEY);
  if (!verify(null, Buffer.from(parsed.signed, "ascii"), pub, parsed.signature)) return { ok: false, reason: "The license key signature is not valid." };
  const p = parsed.payload;
  if (p.v !== 1 || !Array.isArray(p.owners) || !Array.isArray(p.features) || !/^\d{4}-\d{2}-\d{2}$/.test(p.exp)) return { ok: false, reason: "The license key payload is malformed." };
  const today = opts.today ?? (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
  if (today > p.exp) return { ok: false, reason: `The license key expired on ${p.exp}.` };
  if (!p.features.includes(need)) return { ok: false, reason: `The license key does not include "${need}".` };
  if (!p.owners.includes("*")) {
    if (!owner) return { ok: false, reason: "Could not tell which GitHub owner this repository belongs to. Pass --owner <login>." };
    if (!p.owners.map((o) => o.toLowerCase()).includes(owner.toLowerCase())) return { ok: false, reason: `The license key is for ${p.owners.join(", ")}, not ${owner}.` };
  }
  return { ok: true, payload: p };
}

// src/cli/sarif.ts
init_text();
init_types();
var LEVEL = { broken: "error", exposed: "warning", quantum: "note" };
function toSarif(findings, version) {
  const alerts = findings.filter((f) => f.severity !== "info");
  const ruleIds = [...new Set(alerts.map((f) => f.ruleId))];
  const rules = ruleIds.map((id) => {
    const f = alerts.find((x) => x.ruleId === id);
    return {
      id,
      name: id.replace(/[^A-Za-z0-9]+(.)/g, (_m, c) => c.toUpperCase()),
      shortDescription: { text: f.title },
      fullDescription: { text: f.detail },
      help: { text: `${f.detail} Fix: ${CATEGORY[f.category]?.short ?? f.category}.` },
      defaultConfiguration: { level: LEVEL[f.tier] },
      properties: { tags: ["security", "cryptography", f.category, TIER_LABEL[f.tier]], precision: "high", "security-severity": (Math.max(...alerts.filter((x) => x.ruleId === id).map((x) => x.score)) / 10).toFixed(1) }
    };
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Keytate Fix", semanticVersion: version, informationUri: "https://keytate.com", rules } },
        automationDetails: { id: "keytate-fix/" },
        results: alerts.map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: ruleIds.indexOf(f.ruleId),
          level: LEVEL[f.tier],
          message: { text: `${f.title}. ${TIER_LABEL[f.tier]}, risk ${f.score}/100.` },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.file, uriBaseId: "%SRCROOT%" }, region: { startLine: f.line } } }],
          partialFingerprints: { "keytateFinding/v1": f.fingerprint },
          properties: { tier: f.tier, severity: f.severity, score: f.score, contexts: f.contexts, fix: f.fix.kind }
        }))
      }
    ]
  };
}

// src/cli/main.ts
var CLI_VERSION = "0.1.0";
var HELP = `keytate-fix ${CLI_VERSION}: find weak and quantum-vulnerable crypto, and fix it safely.

Usage
  keytate-fix scan [path]   Rank findings by risk and write a CycloneDX 1.6 CBOM. Free.
  keytate-fix fix  [path]   Apply safe fixes to the working tree. Never commits. Needs a license.
  keytate-fix pr            Open fix pull requests with GITHUB_TOKEN. Needs a license.
  keytate-fix license [key] Show what a license key unlocks.

Options
  --cbom <file>        CBOM path (default keytate-cbom.json; "-" to skip)
  --sarif <file>       Also write SARIF 2.1.0 for GitHub code scanning
  --json               Print findings as JSON instead of a table
  --summary <file>     Append a Markdown summary (for $GITHUB_STEP_SUMMARY)
  --fail-on <tier>     Exit 1 if any finding is at this tier or worse: broken, exposed or quantum
  --categories <list>  fix/pr: only these categories (tls,pq-kex,weak-hash,weak-cipher,randomness,jwt,rsa-key-size)
  --report <file>      fix: write what changed, with each Data migration section, as Markdown
  --license <key>      License key (or KEYTATE_FIX_LICENSE)
  --owner <login>      GitHub owner of this repo, when it cannot be read from the git remote
  --repo <owner/name>  pr: repository (default GITHUB_REPOSITORY)
  --limit <n>          Rows in the table (default 25; 0 for all)

Exit codes: 0 ok, 1 --fail-on reached, 2 error, 3 license required or invalid.`;
function parseArgs(argv) {
  const flags = {};
  const pos = [];
  const takesValue = /* @__PURE__ */ new Set(["cbom", "sarif", "fail-on", "categories", "report", "license", "owner", "repo", "limit", "summary"]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=", 2);
      if (v !== void 0) flags[k] = v;
      else if (takesValue.has(k)) flags[k] = argv[++i] ?? "";
      else flags[k] = true;
    } else pos.push(a);
  }
  return { cmd: pos[0] ?? "help", path: pos[1] ?? ".", flags };
}
var Usage = class extends Error {
};
function failing(findings, threshold) {
  if (!threshold) return [];
  if (threshold === true || !TIERS.includes(threshold)) throw new Usage(`--fail-on must be one of ${TIERS.join(", ")}`);
  const max = TIERS.indexOf(threshold);
  return findings.filter((f) => f.severity !== "info" && TIERS.indexOf(f.tier) <= max);
}
function repoOwner(root, flags, env) {
  if (typeof flags.owner === "string") return flags.owner;
  if (typeof flags.repo === "string") return flags.repo.split("/")[0];
  if (env.GITHUB_REPOSITORY) return env.GITHUB_REPOSITORY.split("/")[0];
  try {
    const url = execFileSync("git", ["-C", root, "config", "--get", "remote.origin.url"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    return url.match(/github\.com[:/]([^/]+)\//)?.[1] ?? null;
  } catch {
    return null;
  }
}
function table(findings, limit) {
  const rows = findings.filter((f) => f.severity !== "info");
  const shown = limit > 0 ? rows.slice(0, limit) : rows;
  const out = ["", " RISK  TIER      SEVERITY  FINDING" + " ".repeat(40) + "LOCATION"];
  for (const f of shown) out.push(` ${String(f.score).padStart(4)}  ${f.tier.padEnd(8)}  ${f.severity.padEnd(8)}  ${f.title.slice(0, 46).padEnd(46)} ${f.file}:${f.line}`);
  if (shown.length < rows.length) out.push(` ... ${rows.length - shown.length} more (--limit 0 for all, --json for everything)`);
  return out;
}
async function scanCommand(a, io) {
  const root = resolve2(io.cwd, a.path);
  const scan = await scanRepo(root);
  const grade = gradeRepo(scan.findings);
  const counts = grade.counts;
  const cbomPath = a.flags.cbom === "-" ? null : resolve2(io.cwd, typeof a.flags.cbom === "string" ? a.flags.cbom : "keytate-cbom.json");
  const cbom = buildCbom({ repo: root, commit: gitHead(root) ?? "working-tree", findings: scan.findings, dependencies: scan.facts.dependencies });
  if (cbomPath) writeJson(cbomPath, cbom);
  if (typeof a.flags.sarif === "string") writeJson(resolve2(io.cwd, a.flags.sarif), toSarif(scan.findings, CLI_VERSION));
  if (typeof a.flags.summary === "string") {
    const top = scan.findings.filter((f) => f.severity !== "info").slice(0, 15);
    const md = [
      `## Keytate Fix: grade ${grade.grade}`,
      ``,
      `${REPO_RUBRIC.meaning[grade.grade]} ${counts.broken} broken, ${counts.exposed} exposed, ${counts.quantum} quantum exposed across ${scan.filesScanned} files.`,
      ``,
      `| Risk | Tier | Finding | Location |`,
      `| ---: | --- | --- | --- |`,
      ...top.map((f) => `| ${f.score} | ${TIER_LABEL[f.tier]} | ${f.title.replace(/\|/g, "\\|")} | \`${f.file}:${f.line}\` |`),
      ``,
      `Scanned on this runner. No code left it.`,
      ``
    ].join("\n");
    appendFileSync(resolve2(io.cwd, a.flags.summary), md);
  }
  if (a.flags.json) {
    io.out(JSON.stringify({ version: CLI_VERSION, grade: grade.grade, counts, filesScanned: scan.filesScanned, findings: scan.findings }, null, 2));
  } else {
    io.out(`Grade ${grade.grade}: ${REPO_RUBRIC.meaning[grade.grade]}`);
    io.out(`${scan.filesScanned} files, ${counts.broken} broken, ${counts.exposed} exposed, ${counts.quantum} quantum exposed.`);
    for (const l of table(scan.findings, typeof a.flags.limit === "string" ? Number(a.flags.limit) : 25)) io.out(l);
    if (cbomPath) io.out(`
CBOM: ${cbomPath} (CycloneDX ${cbom.specVersion}, ${cbom.components.length} components)`);
    if (typeof a.flags.sarif === "string") io.out(`SARIF: ${resolve2(io.cwd, a.flags.sarif)}`);
  }
  const bad = failing(scan.findings, a.flags["fail-on"]);
  if (bad.length) io.err(`
${bad.length} finding(s) at or above --fail-on ${a.flags["fail-on"]}.`);
  return { code: bad.length ? 1 : 0, root, findings: scan.findings };
}
function categoriesFilter(a) {
  if (typeof a.flags.categories !== "string") return null;
  const list = a.flags.categories.split(",").map((s) => s.trim()).filter(Boolean);
  for (const c of list) if (!(c in CATEGORY)) throw new Usage(`unknown category ${c}`);
  return new Set(list);
}
function license(a, io, need, owner) {
  return verifyLicense(typeof a.flags.license === "string" ? a.flags.license : io.env.KEYTATE_FIX_LICENSE, need, owner, { publicKey: io.licensePublicKey });
}
async function fixCommand(a, io) {
  const root = resolve2(io.cwd, a.path);
  const lic = license(a, io, "fix", repoOwner(root, a.flags, io.env));
  if (!lic.ok) {
    io.err(lic.reason);
    return 3;
  }
  const only = categoriesFilter(a);
  const scan = await scanRepo(root);
  const plan = await planFixes(scan, { allowPrs: true });
  const files = new Map(scan.files.map((f) => [f.path, f]));
  const prs = [];
  for (const category of PR_CATEGORIES) {
    if (only && !only.has(category)) continue;
    const current = [...files.values()];
    const findings = current.flatMap((f) => scanFile(f, scan.facts)).filter((f) => f.category === category);
    if (!findings.some((f) => f.fix.kind === "codemod")) continue;
    const step = await planFixes({ findings, facts: scan.facts, files: current }, { allowPrs: true });
    for (const p of step.prs) {
      for (const f of p.files) files.set(f.path, { ...files.get(f.path), content: f.content });
      prs.push(p);
    }
  }
  const report = [`# Keytate Fix: changes applied to the working tree`, ``, `Nothing was committed. Review with \`git diff\`.`, ``];
  for (const f of files.values()) if (f.content !== scan.files.find((o) => o.path === f.path).content) writeFileSync(join3(root, f.path), f.content);
  for (const p of prs) {
    io.out(`${CATEGORY[p.category].short}: ${p.files.length} file(s), ${p.findings.length} finding(s)${p.formatChanging ? ", format-changing" : ""}`);
    for (const m of p.migrations) io.out(`  Data migration, ${m.subject}: ${m.compat}`);
    report.push(`---`, ``, `# ${CATEGORY[p.category].title}`, ``, prBody({ ...p, category: p.category }).replace(/\n---\nOpened by Keytate Fix[\s\S]*$/, ""), ``);
  }
  const issues = plan.issues.filter((i) => !only || only.has(i.category));
  for (const i of issues) {
    io.out(`${CATEGORY[i.category].short}: ${i.items.length} finding(s) need a human (see report)`);
    report.push(`---`, ``, `# Needs a human: ${CATEGORY[i.category].short}`, ``, issueBody({ category: i.category, items: i.items, repoUrl: ".", sha: "HEAD" }).replace(/\n---\nOpened by Keytate Fix[\s\S]*$/, ""), ``);
  }
  if (!prs.length) io.out("Nothing to fix automatically.");
  if (typeof a.flags.report === "string") {
    writeFileSync(resolve2(io.cwd, a.flags.report), report.join("\n"));
    io.out(`Report: ${resolve2(io.cwd, a.flags.report)}`);
  }
  io.out(`
Applied to the working tree. Nothing was committed.`);
  return failing(scan.findings, a.flags["fail-on"]).length ? 1 : 0;
}
async function prCommand(a, io) {
  const full = typeof a.flags.repo === "string" ? a.flags.repo : io.env.GITHUB_REPOSITORY;
  const token = io.env.GITHUB_TOKEN;
  if (!full || !/^[\w.-]+\/[\w.-]+$/.test(full)) throw new Usage("pr needs --repo owner/name or GITHUB_REPOSITORY");
  if (!token) throw new Usage("pr needs GITHUB_TOKEN (the workflow's own token is enough)");
  const lic = license(a, io, "pr", full.split("/")[0]);
  if (!lic.ok) {
    io.err(lic.reason);
    return 3;
  }
  const { GitHub: GitHub2 } = await Promise.resolve().then(() => (init_client(), client_exports));
  const { runRepo: runRepo2 } = await Promise.resolve().then(() => (init_pipeline(), pipeline_exports));
  const r = await runRepo2({ gh: new GitHub2(async () => token), fullName: full, allowFixes: true, inlineEngine: true });
  const only = categoriesFilter(a);
  for (const p of r.prs.filter((x) => !only || only.has(x.category))) io.out(`PR ${p.category}: ${p.action}${p.url ? ` ${p.url}` : ""}${p.reason ? ` (${p.reason})` : ""}`);
  for (const i of r.issues) io.out(`issue ${i.category}: ${i.action} ${i.url}`);
  for (const e of r.fixErrors) io.err(`error: ${e}`);
  return r.fixErrors.length ? 2 : failing(r.findings, a.flags["fail-on"]).length ? 1 : 0;
}
function licenseCommand(a, io) {
  const key = a.path !== "." ? a.path : typeof a.flags.license === "string" ? a.flags.license : io.env.KEYTATE_FIX_LICENSE;
  const parsed = key ? parseLicense(key) : null;
  if (!parsed) {
    io.err("No license key, or not in KFX1.<payload>.<signature> form.");
    return 3;
  }
  const check2 = verifyLicense(key, "fix", null, { publicKey: io.licensePublicKey });
  io.out(JSON.stringify(parsed.payload, null, 2));
  io.out(check2.ok || /owner/.test(check2.reason) ? "Signature valid." : check2.reason);
  return check2.ok || /owner/.test(check2.reason) ? 0 : 3;
}
function gitHead(root) {
  try {
    return execFileSync("git", ["-C", root, "rev-parse", "HEAD"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return null;
  }
}
function writeJson(path, value) {
  mkdirSync(dirname3(path), { recursive: true });
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
}
async function run(argv, io) {
  const a = parseArgs(argv);
  try {
    if (a.flags.version || a.cmd === "version") {
      io.out(CLI_VERSION);
      return 0;
    }
    switch (a.cmd) {
      case "scan":
        return (await scanCommand(a, io)).code;
      case "fix":
        return await fixCommand(a, io);
      case "pr":
        return await prCommand(a, io);
      case "license":
        return licenseCommand(a, io);
      case "help":
        io.out(HELP);
        return 0;
      default:
        throw new Usage(`unknown command ${a.cmd}`);
    }
  } catch (e) {
    io.err(e instanceof Usage ? `${e.message}

${HELP}` : `error: ${e.message.split("\n")[0]}`);
    return 2;
  }
}

// src/cli/bin.ts
run(process.argv.slice(2), { out: (s) => process.stdout.write(s + "\n"), err: (s) => process.stderr.write(s + "\n"), env: process.env, cwd: process.cwd() }).then((code2) => process.exit(code2));
