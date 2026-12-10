const utf8 = new TextEncoder();

function fromHex(text) {
  if (!text.length || text.length % 2 || /[^0-9a-f]/i.test(text)) {
    throw new Error("Hex 必须由完整的十六进制字节组成。");
  }
  return Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
}

function encode(bytes, format) {
  if (format === "base64") return btoa(String.fromCharCode(...bytes));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
    format === "colon" ? ":" : "",
  );
}

function masterKey(text) {
  const invalid = () => new Error("主密钥编码无效，解码后必须恰好为 32 字节。");
  if (/[\0\r\n]/.test(text)) throw invalid();
  if (/^(?:0x)?[a-f0-9]{64}$/i.test(text))
    return fromHex(text.replace(/^0x/i, ""));
  if (/^(?:[a-f0-9]{2}:){31}[a-f0-9]{2}$/i.test(text))
    return fromHex(text.replaceAll(":", ""));
  if (/^[a-zA-Z0-9+/]{43}=$/.test(text)) {
    const binary = atob(text);
    if (btoa(binary) === text)
      return Uint8Array.from(binary, (c) => c.charCodeAt(0));
  }
  if (!/^b['"]/.test(text) || text.at(-1) !== text[1]) throw invalid();
  const escaped = { n: 10, r: 13, t: 9, "\\": 92, "'": 39, '"': 34 };
  const body = text.slice(2, -1);
  const bytes = [];
  for (let i = 0; i < body.length; i++) {
    if (bytes.length === 32 || body.charCodeAt(i) > 127) throw invalid();
    if (body[i] !== "\\") bytes.push(body.charCodeAt(i));
    else if (body[++i] === "x") {
      const pair = body.slice(i + 1, i + 3);
      if (!/^[a-f0-9]{2}$/i.test(pair)) throw invalid();
      bytes.push(parseInt(pair, 16));
      i += 2;
    } else if (Object.hasOwn(escaped, body[i])) bytes.push(escaped[body[i]]);
    else throw invalid();
  }
  if (bytes.length !== 32) throw invalid();
  return Uint8Array.from(bytes);
}

function saltBytes(text) {
  if (!text) return utf8.encode("AltasCI/HKDF-SHA256/default-salt/v1");
  if (/[\0\r\n]/.test(text)) throw new Error("Salt 必须为单行文本。");
  let bytes;
  if (text.startsWith("hex:")) bytes = fromHex(text.slice(4));
  else if (text.startsWith("text:")) bytes = utf8.encode(text.slice(5));
  else throw new Error("Salt 须留空或使用 hex: 或 text: 前缀。");
  if (!bytes.length || bytes.length > 256)
    throw new Error("Salt 必须为 1–256 字节。");
  return bytes;
}

function subtle() {
  if (!globalThis.crypto?.subtle)
    throw new Error("此操作需要通过 HTTPS 或 localhost 打开网页。");
  return crypto.subtle;
}

function checkLength(size) {
  if (![16, 24, 32].includes(size))
    throw new Error("长度必须为 16、24 或 32 字节。");
}

async function derive(raw, algorithm, size, format) {
  try {
    const key = await subtle().importKey("raw", raw, algorithm.name, false, [
      "deriveBits",
    ]);
    const bytes = new Uint8Array(
      await subtle().deriveBits(algorithm, key, size * 8),
    );
    try {
      return encode(bytes, format);
    } finally {
      bytes.fill(0);
    }
  } finally {
    raw.fill(0);
  }
}

// Check the complete legacy protocol once before deriving with user input.
export const sampleMaster =
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
export const sampleDomain = "infra/altasci_db_core/admin";
let protocolCheck;
export async function hkdf(master, domain, salt, size, format) {
  protocolCheck ??= deriveSubkey(sampleMaster, sampleDomain, "", 32, "hex");
  if (
    (await protocolCheck) !==
    "03e089608e52302c81987976849f30fe1a60bb874fe902ac318a04b1399e2665"
  )
    throw new Error("HKDF 协议自检失败。");
  return deriveSubkey(master, domain, salt, size, format);
}

function deriveSubkey(master, domain, salt, size, format) {
  checkLength(size);
  if (
    !domain ||
    utf8.encode(domain).length > 128 ||
    /[\x00-\x1f\x7f]/.test(domain)
  )
    throw new Error(
      "域必须为 1–128 个 UTF-8 字节，且不能包含 ASCII 控制字符。",
    );
  const algorithm = {
    name: "HKDF",
    hash: "SHA-256",
    salt: saltBytes(salt),
    info: utf8.encode("AltasCI/HKDF/v1/domain/" + domain),
  };
  return derive(masterKey(master), algorithm, size, format);
}

export function passwordKey(password, salt) {
  if (!password) throw new Error("请输入主口令。");
  if (!/^[a-f0-9]{32}$/i.test(salt) || salt.length !== 32)
    throw new Error("请输入 32 个 Hex 字符作为 16 字节 Salt。");
  return derive(
    utf8.encode(password),
    {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations: 600000,
      salt: fromHex(salt),
    },
    32,
    "base64",
  );
}

export async function digest(text, algorithm) {
  return encode(
    new Uint8Array(await subtle().digest(algorithm, utf8.encode(text))),
    "hex",
  );
}

export function randomBytes(size, format) {
  checkLength(size);
  const bytes = crypto.getRandomValues(new Uint8Array(size));
  try {
    return encode(bytes, format);
  } finally {
    bytes.fill(0);
  }
}
