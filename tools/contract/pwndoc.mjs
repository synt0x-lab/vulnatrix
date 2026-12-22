// Runs inside a PwnDoc backend image next to the real server and sends the file
// to the endpoint that the import page uses.
import { readFileSync } from "node:fs";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // the image's self-signed test certificate
const base = "https://127.0.0.1:4242/api";
const list = JSON.parse(readFileSync("/in/vulnatrix-pwndoc.json", "utf8"));
if (!Array.isArray(list) || list[0].id) throw new Error("PwnDoc would read this as another format");
let cookie = "";
const call = async (method, path, body) => {
  const r = await fetch(base + path, {
    method, headers: { "Content-Type": "application/json", Cookie: cookie }, body: body && JSON.stringify(body),
  });
  const set = r.headers.getSetCookie().map((c) => c.split(";")[0]);
  if (set.length) cookie = set.join("; ");
  return { status: r.status, datas: (await r.json()).datas };
};
for (let i = 0; ; i++) {
  try { await call("GET", "/users/init"); break; } catch (e) { if (i > 60) throw e; await new Promise((r) => setTimeout(r, 500)); }
}
const user = { username: "contract", password: "Contract-Test-1", firstname: "a", lastname: "b" };
await call("POST", "/users/init", user);
const login = await call("POST", "/users/token", user);
if (login.status !== 200) throw new Error("login: " + JSON.stringify(login));
for (const run of [1, 2]) {
  const r = await call("POST", "/vulnerabilities", list);
  console.log(`  import ${run}: ${r.status} ${JSON.stringify(r.datas).slice(0, 160)}`);
  if (run === 1 && (r.status !== 201 || r.datas.created !== list.length)) process.exit(1);
}
const stored = (await call("GET", "/vulnerabilities/export")).datas;
if (stored.length !== list.length) throw new Error(`${stored.length} stored`);
for (const v of stored) {
  const want = list.find((x) => x.details[0].title === v.details[0].title).details[0];
  for (const k of Object.keys(want)) {
    if (JSON.stringify(v.details[0][k]) !== JSON.stringify(want[k])) throw new Error(`${want.title}: ${k} changed`);
  }
  console.log("  stored unchanged:", v.details[0].title, "| cvss", v.cvssv3 ?? null, v.cvssv4 ?? null);
}

// With --include-typical-cvss, into an empty library.
const withCvss = JSON.parse(readFileSync("/in/pwndoc-cvss.json", "utf8"));
await call("DELETE", "/vulnerabilities");
const again = await call("POST", "/vulnerabilities", withCvss);
if (again.status !== 201) throw new Error("import with CVSS: " + JSON.stringify(again));
const rated = (await call("GET", "/vulnerabilities/export")).datas.filter((v) => v.cvssv4).length;
const sent = withCvss.filter((v) => v.cvssv4).length;
if (!sent || rated !== (process.env.CVSS4 === "yes" ? sent : 0)) throw new Error(`${sent} vectors sent, ${rated} stored`);
console.log(`  with vectors: ${sent} sent, ${rated} stored`);
