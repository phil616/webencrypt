import {
  sampleMaster,
  sampleDomain,
  hkdf,
  passwordKey,
  digest,
  randomBytes,
} from "./toolkit-crypto.mjs";

const el = (id) => document.getElementById("tk-" + id);
const form = document.getElementById("toolkit-form");
const labels = {
  hkdf: "派生子密钥",
  password: "派生口令",
  random: "生成随机字节",
  digest: "计算摘要",
  inspect: "读取证书",
  verify: "验证证书链",
};
const secret = (op) => ["hkdf", "password", "random"].includes(op);
let revision = 0;
let result = "";

function setStatus(message, error = false) {
  const status = el("status");
  status.className = message
    ? "alert " + (error ? "alert-danger" : "tool-status")
    : "";
  status.textContent = message;
}

function clearResult() {
  revision++;
  result = "";
  el("result").value = "";
  el("output").hidden = true;
  setStatus("");
  el("submit").disabled = false;
}

function changeTool() {
  clearResult();
  const op = el("operation").value;
  for (const group of form.querySelectorAll("fieldset")) {
    group.disabled = group.hidden = !group.dataset.tools
      .split(" ")
      .includes(op);
  }
  el("master").value = el("pass").value = "";
  el("submit").textContent = labels[op];
  el("memory").hidden = !secret(op);
}

el("operation").addEventListener("change", changeTool);
form.addEventListener("input", clearResult);
form.addEventListener("reset", () => {
  clearResult();
  queueMicrotask(changeTool);
});
document
  .getElementById("toolkit-tab")
  .addEventListener("hide.bs.tab", () => form.reset());

el("demo").addEventListener("click", () => {
  clearResult();
  el("master").value = sampleMaster;
  el("domain").value = sampleDomain;
  el("salt").value = "";
  el("length").value = "32";
  el("format").value = "hex";
});
el("generate-salt").addEventListener("click", () => {
  clearResult();
  el("password-salt").value = randomBytes(16, "hex");
});
function showResult(visible) {
  el("result-body").hidden = !visible;
  el("reveal").setAttribute("aria-expanded", String(visible));
  el("result").value = visible ? result : "";
  el("reveal").textContent = visible ? "隐藏结果" : "显示结果";
}
el("reveal").addEventListener("click", () =>
  showResult(el("result-body").hidden),
);

el("copy").addEventListener("click", async () => {
  const current = revision;
  try {
    await navigator.clipboard.writeText(result);
    if (current === revision) setStatus("结果已复制到剪贴板");
  } catch {
    if (current === revision)
      setStatus("无法访问剪贴板，请显示并手动复制结果。", true);
  }
});
window.addEventListener("pagehide", () => form.reset());

async function calculate(op) {
  const size = Number(el("length").value);
  const format = el("format").value;
  switch (op) {
    case "hkdf":
      return hkdf(
        el("master").value,
        el("domain").value,
        el("salt").value,
        size,
        format,
      );
    case "password":
      return passwordKey(el("pass").value, el("password-salt").value);
    case "digest":
      return digest(el("text").value, el("hash").value);
    case "random":
      return randomBytes(size, format);
    default: {
      if (!window.certificateTool)
        throw new Error("证书模块尚未就绪，请稍后重试。");
      const response = window.certificateTool(
        el("chain").value,
        el("roots").value,
        op === "verify",
      );
      if (response.error) throw new Error(response.error);
      return response.result;
    }
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearResult();
  const current = revision;
  const op = el("operation").value;
  el("submit").disabled = true;
  setStatus("正在处理…");
  try {
    const value = await calculate(op);
    if (revision !== current) return;
    result = value;
    el("master").value = el("pass").value = "";
    el("output").hidden = false;
    el("reveal").hidden = !secret(op);
    showResult(!secret(op));
    setStatus("已完成");
  } catch (err) {
    if (revision === current) setStatus(err.message, true);
  } finally {
    if (revision === current) el("submit").disabled = false;
  }
});
