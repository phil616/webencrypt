import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import {
  hkdf,
  passwordKey,
  digest,
  randomBytes,
} from "../src/toolkit-crypto.mjs";

const raw = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const hex = raw.toString("hex");
const domain = "infra/altasci_db_core/admin";

test("recovers legacy HKDF keys in all five master encodings", async () => {
  for (const master of [
    hex,
    "0X" + hex.toUpperCase(),
    hex.match(/../g).join(":"),
    raw.toString("base64"),
    "b'" +
      hex
        .match(/../g)
        .map((b) => "\\x" + b)
        .join("") +
      "'",
  ]) {
    assert.equal(
      await hkdf(master, domain, "", 32, "hex"),
      "03e089608e52302c81987976849f30fe1a60bb874fe902ac318a04b1399e2665",
    );
  }
  assert.equal(
    await hkdf(hex, "storage/db-prod", "hex:00ff10", 16, "base64"),
    "TYGrOIGw9DfPWMlChK7I2Q==",
  );
  assert.equal(
    await hkdf(hex, "storage/db-prod", "text:测试", 24, "colon"),
    "10:5c:b7:39:ae:93:a6:26:7f:79:ca:86:7c:87:4c:46:f0:ae:4f:7c:ec:10:ea:b0",
  );
});

test("rejects ambiguous encodings and enforces byte limits", async () => {
  for (const key of [
    "A".repeat(42) + "B=",
    hex + " ",
    "b'\\u0000'",
    hex.slice(2),
  ])
    await assert.rejects(() => hkdf(key, domain, "", 32, "hex"));
  for (const value of ["", "bad\tname", "域".repeat(43)])
    await assert.rejects(() => hkdf(hex, value, "", 32, "hex"));
  for (const salt of ["hex:1", "text:", "salt", "text:" + "盐".repeat(86)])
    await assert.rejects(() => hkdf(hex, domain, salt, 32, "hex"));
});

test("matches desktop password derivation and exact UTF-8 text digests", async () => {
  assert.equal(
    await passwordKey("fixture", hex.slice(0, 32)),
    "8v3Ke3GUJyCUP6BjbO+kEgrqfdXM41ReuV5BebtkSHA=",
  );
  assert.throws(() => passwordKey("", hex.slice(0, 32)));
  assert.throws(() => passwordKey("fixture", "abcd"));
  for (const text of ["", " 空格\n"]) {
    for (const hash of ["SHA-256", "SHA-512"]) {
      assert.equal(
        await digest(text, hash),
        createHash(hash.replace("-", "")).update(text).digest("hex"),
      );
    }
  }
  for (const size of [16, 24, 32]) {
    assert.equal(
      Buffer.from(randomBytes(size, "base64"), "base64").length,
      size,
    );
    assert.equal(randomBytes(size, "colon").split(":").length, size);
  }
});
