(() => {
  "use strict";
  const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor", ".tox", ".mypy_cache", "target", ".idea", ".next", ".gradle"]);
  const BIN_EXT = /\.(png|jpe?g|gif|webp|ico|svg|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|so|dylib|dll|exe|bin|o|a|woff2?|ttf|otf|eot|mp[34]|mov|avi|wasm|pyc|lock|min\.js|map)$/i;
  const MAX_FILE = 2_000_000, MAX_FILES = 40_000, MAX_TOTAL = 300_000_000;
  const PRI = { P1: "Critical", P2: "High", P3: "Low", INFO: "Already PQC" };
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const worker = new Worker("assets/worker.js");
  let result = null, projectName = "project";

  const setStatus = (msg, err = false) => { const s = $("status"); s.textContent = msg; s.classList.toggle("err", err); };
  const setBusy = (busy) => ["pickDir", "pickZip", "sample", "ghGo"].forEach((id) => ($(id).disabled = busy));

  worker.onmessage = ({ data }) => {
    if (data.type === "ready") { setBusy(false); setStatus(`Scanner ready (${data.rules} rules). Choose a folder or .zip, or paste a GitHub URL.`); }
    else if (data.type === "progress") setStatus(`${data.stage}… ${data.done.toLocaleString()} / ${data.total.toLocaleString()} files`);
    else if (data.type === "error") { setBusy(false); setStatus("Error: " + data.message, true); }
    else if (data.type === "result") { setBusy(false); result = data; render(); }
  };
  worker.postMessage({ type: "init" });

  // ---------- File intake ----------
  function keep(path, size) {
    const parts = path.split("/");
    if (parts.slice(0, -1).some((p) => SKIP_DIRS.has(p))) return false;
    return size <= MAX_FILE && !BIN_EXT.test(path);
  }
  function stripRoot(paths) {
    const firsts = new Set(paths.map((p) => p.split("/")[0]));
    if (firsts.size === 1 && paths.every((p) => p.includes("/"))) { projectName = [...firsts][0]; return paths.map((p) => p.slice(p.indexOf("/") + 1)); }
    return paths;
  }
  async function startScan(entries) {
    // entries: [{path, size, read: () => Promise<ArrayBuffer>}]
    let list = entries.filter((e) => keep(e.path, e.size));
    if (list.length > MAX_FILES) { setStatus(`Too many files (${list.length.toLocaleString()}). Scan a sub-folder or use the CLI.`, true); return; }
    const total = list.reduce((a, e) => a + e.size, 0);
    if (total > MAX_TOTAL) { setStatus("Project is larger than 300 MB of text. Scan a sub-folder or use the CLI.", true); return; }
    if (!list.length) { setStatus("No scannable text files found.", true); return; }
    setBusy(true);
    const paths = stripRoot(list.map((e) => e.path));
    const files = [];
    for (let i = 0; i < list.length; i++) {
      files.push({ path: paths[i], data: await list[i].read() });
      if (i % 200 === 0) setStatus(`Reading files… ${i.toLocaleString()} / ${list.length.toLocaleString()}`);
    }
    worker.postMessage({ type: "scan", files, name: projectName }, files.map((f) => f.data));
  }

  $("pickDir").onclick = () => $("dirInput").click();
  $("pickZip").onclick = () => $("zipInput").click();
  $("dirInput").onchange = (e) => {
    const fl = [...e.target.files];
    projectName = "project";
    startScan(fl.map((f) => ({ path: f.webkitRelativePath || f.name, size: f.size, read: () => f.arrayBuffer() })));
    e.target.value = "";
  };
  $("zipInput").onchange = (e) => { const f = e.target.files[0]; if (f) scanZip(f); e.target.value = ""; };

  async function scanZip(file) {
    if (!window.JSZip) { setStatus("Zip support failed to load; choose a folder instead.", true); return; }
    setStatus("Opening zip…");
    try {
      const zip = await JSZip.loadAsync(file);
      projectName = file.name.replace(/\.zip$/i, "");
      const entries = [];
      zip.forEach((path, z) => { if (!z.dir) entries.push({ path, size: z._data?.uncompressedSize ?? 0, read: () => z.async("arraybuffer") }); });
      await startScan(entries);
    } catch (err) { setStatus("Could not read zip: " + err.message, true); }
  }

  // Drag and drop (folders via the entries API, or a zip)
  const drop = $("drop");
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, () => drop.classList.remove("over")));
  drop.addEventListener("drop", async (e) => {
    e.preventDefault();
    if ($("pickDir").disabled) return;
    const items = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
    if (items.length === 1 && items[0].isFile && /\.zip$/i.test(items[0].name)) { items[0].file((f) => scanZip(f)); return; }
    setStatus("Collecting files…");
    const out = [];
    const walk = (entry, prefix) => new Promise((resolve) => {
      if (entry.isFile) {
        entry.file((f) => { out.push({ path: prefix + f.name, size: f.size, read: () => f.arrayBuffer() }); resolve(); }, resolve);
      } else if (entry.isDirectory) {
        if (SKIP_DIRS.has(entry.name)) return resolve();
        const reader = entry.createReader(), all = [];
        const next = () => reader.readEntries(async (batch) => {
          if (!batch.length) { for (const c of all) await walk(c, prefix + entry.name + "/"); resolve(); }
          else { all.push(...batch); next(); }
        }, resolve);
        next();
      } else resolve();
    });
    for (const it of items) await walk(it, "");
    projectName = items.length === 1 && items[0].isDirectory ? items[0].name : "project";
    startScan(out);
  });

  $("sample").onclick = async () => {
    setStatus("Loading sample project…");
    const res = await fetch("assets/sample.json");
    const sample = await res.json();
    const enc = new TextEncoder();
    projectName = "sample-repo";
    startScan(Object.entries(sample).map(([path, text]) => ({ path: "sample-repo/" + path, size: text.length, read: async () => enc.encode(text).buffer })));
  };

  // ---------- Public GitHub repository, fetched straight from GitHub into this browser ----------
  const GH_MAX_FILES = 5000, GH_MAX_TOTAL = 80_000_000, GH_PARALLEL = 12;
  function parseGithub(input) {
    let s = input.trim().replace(/\.git$/, "").replace(/\/+$/, "");
    if (/^[\w.-]+\/[\w.-]+$/.test(s)) s = "github.com/" + s;
    const m = s.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+)(?:\/tree\/([^/]+)(?:\/(.+))?)?$/i);
    return m ? { owner: m[1], repo: m[2], ref: m[3] ? decodeURIComponent(m[3]) : "", sub: m[4] ? decodeURIComponent(m[4]) : "" } : null;
  }
  async function ghJson(url) {
    const r = await fetch(url, { headers: { Accept: "application/vnd.github+json" } });
    if (r.status === 404) throw new Error("Repository or branch not found. Only public repositories can be scanned by URL.");
    if ((r.status === 403 || r.status === 429) && r.headers.get("x-ratelimit-remaining") === "0")
      throw new Error("GitHub's limit for anonymous requests from your network is used up (60 an hour). Try again later, or download the repo as a .zip and choose it above.");
    if (!r.ok) throw new Error(`GitHub returned ${r.status}.`);
    return r.json();
  }
  async function scanGithub(input) {
    const g = parseGithub(input);
    if (!g) { setStatus("Enter a GitHub repository URL, like https://github.com/owner/repo", true); return; }
    setBusy(true);
    try {
      setStatus(`Asking GitHub for ${g.owner}/${g.repo}…`);
      const api = `https://api.github.com/repos/${encodeURIComponent(g.owner)}/${encodeURIComponent(g.repo)}`;
      const ref = g.ref || (await ghJson(api)).default_branch;
      const tree = await ghJson(`${api}/git/trees/${encodeURIComponent(ref)}?recursive=1`);
      const prefix = g.sub ? g.sub + "/" : "";
      let blobs = tree.tree.filter((t) => t.type === "blob" && t.path.startsWith(prefix))
        .map((t) => ({ path: t.path.slice(prefix.length), size: t.size || 0 }))
        .filter((t) => keep(t.path, t.size));
      if (!blobs.length) throw new Error("No scannable text files found in that repository.");
      if (blobs.length > GH_MAX_FILES || blobs.reduce((a, b) => a + b.size, 0) > GH_MAX_TOTAL)
        throw new Error(`That repository is too large to fetch file by file (${blobs.length.toLocaleString()} files). Paste a sub-folder URL (…/tree/main/src), download it as a .zip, or use the command-line tool.`);
      projectName = g.repo + (g.sub ? "/" + g.sub : "");
      const raw = (p) => `https://raw.githubusercontent.com/${g.owner}/${g.repo}/${tree.sha}/${(prefix + p).split("/").map(encodeURIComponent).join("/")}`;
      const files = new Array(blobs.length);
      let next = 0, done = 0, failed = 0;
      const pull = async () => {
        while (next < blobs.length) {
          const i = next++;
          try { const r = await fetch(raw(blobs[i].path)); if (!r.ok) throw 0; files[i] = { path: blobs[i].path, data: await r.arrayBuffer() }; }
          catch { failed++; }
          if (++done % 25 === 0 || done === blobs.length) setStatus(`Downloading from GitHub… ${done.toLocaleString()} / ${blobs.length.toLocaleString()} files`);
        }
      };
      await Promise.all(Array.from({ length: GH_PARALLEL }, pull));
      const got = files.filter(Boolean);
      if (!got.length) throw new Error("Could not download any files from GitHub.");
      if (failed) console.warn(`${failed} files could not be downloaded`);
      worker.postMessage({ type: "scan", files: got, name: projectName }, got.map((f) => f.data));
    } catch (err) { setBusy(false); setStatus(err.message || "Could not fetch the repository.", true); }
  }
  $("ghForm").onsubmit = (e) => { e.preventDefault(); if (!$("pickDir").disabled) scanGithub($("ghUrl").value); };

  // ---------- Rendering ----------
  function render() {
    const s = result.cbom.qscan.summary;
    const all = result.cbom.qscan.findings;
    $("intro").classList.add("hidden");
    $("results").classList.remove("hidden");
    $("resTitle").textContent = `Results: ${projectName}`;
    document.title = `PQC scan: ${projectName}`;
    const p1 = s.by_priority.P1 || 0;
    $("tiles").innerHTML = [
      ["Quantum-vulnerable usages", s.total_findings, `in ${s.files_affected} files`],
      ["Critical (P1)", p1, "fix first"],
      ["Harvest-now risk", s.hndl_exposed, "decrypt-later exposure: key exchange, encryption, TLS"],
      ["Already post-quantum", s.pqc_assets_found, "ML-KEM / ML-DSA / SLH-DSA"],
    ].map(([l, v, sub]) => `<div class="tile"><div class="label">${esc(l)}</div><div class="value">${v.toLocaleString()}</div><div class="sub">${esc(sub)}</div></div>`).join("");

    const counts = { P1: 0, P2: 0, P3: 0, INFO: 0 };
    all.forEach((f) => counts[f.priority]++);
    const total = all.length || 1;
    const order = ["P1", "P2", "P3", "INFO"].filter((k) => counts[k]);
    $("pbar").innerHTML = order.map((k) => `<div class="c-${k}" style="flex:${counts[k]}" title="${PRI[k]}: ${counts[k]}"></div>`).join("");
    $("pbar").setAttribute("aria-label", order.map((k) => `${PRI[k]} ${counts[k]}`).join(", "));
    $("legend").innerHTML = ["P1", "P2", "P3", "INFO"].map((k) => `<span><i class="c-${k}"></i>${k === "INFO" ? "" : k + " "}${PRI[k]} <strong>${counts[k]}</strong> <span class="muted">(${Math.round(counts[k] * 100 / total)}%)</span></span>`).join("");

    const roles = [...new Set(all.map((f) => f.role))].sort();
    $("fRole").innerHTML = `<option value="">All roles</option>` + roles.map((r) => `<option>${esc(r)}</option>`).join("");
    drawRows();

    const seen = new Map();
    all.filter((f) => f.threat !== "pqc").forEach((f) => { if (!seen.has(f.rule_id)) seen.set(f.rule_id, []); seen.get(f.rule_id).push(f); });
    $("playbooks").innerHTML = [...seen.entries()].map(([rid, fs]) => {
      const pb = fs[0].playbook;
      return `<div class="pb"><h3>${esc(fs[0].algorithm)} <span class="tag">${esc(rid)}</span> ${pb.human ? '<span class="tag">needs a human decision</span>' : ""}</h3>
        <p>${esc(pb.plan)}</p>${pb.library ? `<p><strong>Use:</strong> ${esc(pb.library)}</p>` : ""}
        ${pb.snippet ? `<pre>${esc(pb.snippet)}</pre>` : ""}
        <p class="muted" style="font-size:13px">${fs.length} location${fs.length > 1 ? "s" : ""}: ${fs.slice(0, 6).map((f) => `<code>${esc(f.file)}:${f.line}</code>`).join(", ")}${fs.length > 6 ? " …" : ""}</p></div>`;
    }).join("") || `<p class="muted">Nothing to fix.</p>`;
    window.scrollTo(0, 0);
    aiInit();
  }

  // ---------- Optional AI review (server-side proxy holds the key) ----------
  const VERDICT = { true_positive: ["Confirmed", "v-yes"], false_positive: ["Likely false positive", "v-no"], needs_human: ["Needs a human", "v-maybe"] };
  function verdictTag(f) {
    if (!f.triage) return "";
    const [label, cls] = VERDICT[f.triage.verdict] || ["Reviewed", "v-maybe"];
    return ` <span class="tag ${cls}" title="AI review">AI: ${label}</span>`;
  }
  async function aiInit() {
    const btn = $("aiRun"), st = $("aiStatus");
    const n = Object.keys(result.windows || {}).length;
    btn.disabled = true;
    if (!n) { st.textContent = "No critical or high findings to review."; return; }
    st.textContent = "Checking AI service…";
    try {
      const r = await fetch("api/health", { cache: "no-store" });
      const ok = r.ok && (await r.json()).ok;
      if (!ok) throw new Error();
      btn.disabled = false;
      st.textContent = `${n} finding${n > 1 ? "s" : ""} will be reviewed.`;
    } catch { st.textContent = "AI review is temporarily unavailable. Your scan results are complete without it."; }
  }
  $("aiRun").onclick = async () => {
    const btn = $("aiRun"), st = $("aiStatus");
    const byFp = new Map(result.cbom.qscan.findings.map((f) => [f.fingerprint, f]));
    const todo = Object.entries(result.windows).filter(([fp]) => byFp.has(fp) && !byFp.get(fp).triage);
    btn.disabled = true;
    let done = 0, failed = 0;
    for (const [fp, code] of todo) {
      const f = byFp.get(fp);
      st.textContent = `Reviewing ${done + failed + 1} of ${todo.length}: ${f.file}:${f.line}`;
      try {
        const r = await fetch("api/triage", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ rule_id: f.rule_id, algorithm: f.algorithm, role: f.role, threat: f.threat, file: f.file, line: f.line,
                                 replacement: f.replacement, plan: f.playbook.plan, library: f.playbook.library || "", code }) });
        const data = await r.json().catch(() => ({}));
        if (r.status === 429) { st.textContent = "Rate limit reached. Wait a minute and press the button again to continue."; btn.disabled = false; drawRows(); return; }
        if (!r.ok || !data.ok) throw new Error(data.error || r.status);
        f.triage = data.triage;
        if (f.triage.verdict === "false_positive") { f.priority = "P3"; f.score = Math.min(f.score, 20); }
        done++;
      } catch (e) {
        failed++;
        if (failed >= 3 && !done) { st.textContent = "AI review is unavailable right now. Try again later."; btn.disabled = false; return; }
      }
      drawRows();
    }
    st.textContent = `AI reviewed ${done} finding${done === 1 ? "" : "s"}${failed ? `, ${failed} could not be reviewed` : ""}. Verdicts are in the table and the CBOM download.`;
    btn.disabled = failed === 0;
  };

  function drawRows() {
    const pri = $("fPri").value, role = $("fRole").value, q = $("fText").value.toLowerCase();
    const rows = result.cbom.qscan.findings.filter((f) =>
      (!pri || f.priority === pri) && (!role || f.role === role) &&
      (!q || `${f.file} ${f.algorithm} ${f.rule_id} ${f.match}`.toLowerCase().includes(q)));
    $("rows").innerHTML = rows.map((f, i) => `
      <tr class="row" data-i="${i}" tabindex="0" aria-expanded="false">
        <td class="sev"><i class="c-${f.priority}"></i>${f.priority === "INFO" ? "PQC" : f.priority} <span class="muted" style="font-weight:400">${PRI[f.priority]}</span></td>
        <td>${esc(f.algorithm)}${f.hndl ? ' <span class="tag" title="Harvest now, decrypt later">HNDL</span>' : ""}${verdictTag(f)}</td>
        <td>${esc(f.role)}</td>
        <td class="loc">${esc(f.file)}:${f.line}</td>
        <td>${esc(f.replacement)}</td>
      </tr>
      <tr class="detail hidden"><td colspan="5">
        <pre>${esc(f.context)}</pre>
        ${f.notes.length ? `<p class="muted">${f.notes.map(esc).join(" ")}</p>` : ""}
        <p><strong>Plan:</strong> ${esc(f.playbook.plan)}${f.playbook.library ? ` <strong>Use:</strong> ${esc(f.playbook.library)}` : ""}</p>
        ${f.triage ? `<div class="ai"><p><strong>AI review:</strong> ${esc(f.triage.rationale)}${f.triage.data_lifetime ? ` <span class="tag">data lifetime: ${esc(f.triage.data_lifetime.replace(/_/g, " "))}</span>` : ""}</p>
          ${f.triage.migration_plan ? `<p>${esc(f.triage.migration_plan)}</p>` : ""}
          ${f.triage.patch ? `<p class="muted" style="font-size:13px">Draft patch. Review before applying:</p><pre>${esc(f.triage.patch)}</pre>` : ""}</div>` : ""}
      </td></tr>`).join("") || `<tr><td colspan="5" class="muted">No findings match the filter.</td></tr>`;
  }
  $("rows").addEventListener("click", (e) => toggle(e.target.closest("tr.row")));
  $("rows").addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(e.target.closest("tr.row")); } });
  function toggle(tr) { if (!tr) return; const d = tr.nextElementSibling; d.classList.toggle("hidden"); tr.setAttribute("aria-expanded", String(!d.classList.contains("hidden"))); }
  ["fPri", "fRole"].forEach((id) => $(id).addEventListener("change", drawRows));
  $("fText").addEventListener("input", drawRows);

  function download(name, body, type) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([body], { type }));
    a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  $("dlCbom").onclick = () => download(`${projectName}-cbom.json`, JSON.stringify(result.cbom, null, 2), "application/json");
  $("dlSarif").onclick = () => download(`${projectName}.sarif`, JSON.stringify(result.sarif, null, 2), "application/json");
  $("dlMd").onclick = () => download(`${projectName}-pqc-report.md`, result.markdown, "text/markdown");
  $("print").onclick = () => window.print();
  $("again").onclick = () => { $("results").classList.add("hidden"); $("intro").classList.remove("hidden"); setStatus("Scanner ready. Choose a folder or .zip."); };
  // ---------- Website check (server connects out; only the domain is sent) ----------
  const KEX = {
    pq_default: ["Post-quantum", "INFO"], pq_supported: ["Classical by default", "P2"], kyber_draft: ["Draft Kyber only", "P1"],
    classical: ["Classical", "P1"], no_tls13: ["No TLS 1.3", "P1"], unknown: ["Unknown", "P2"],
  };
  let siteReport = null;
  $("siteForm").onsubmit = async (e) => {
    e.preventDefault();
    const host = $("siteHost").value.trim();
    if (!host) return;
    const st = $("siteStatus"), btn = $("siteGo");
    btn.disabled = true; st.classList.remove("err"); $("siteOut").classList.add("hidden");
    st.textContent = `Connecting to ${host}…`;
    try {
      const r = await fetch("api/tls", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ host }) });
      if (r.status === 429) throw new Error("Too many checks from your network. Wait a minute and try again.");
      const data = await r.json().catch(() => ({}));
      if (!data.ok) throw new Error(data.error || "The check is unavailable right now.");
      siteReport = data.report; st.textContent = ""; renderSite(siteReport);
    } catch (err) { st.textContent = err.message; st.classList.add("err"); }
    finally { btn.disabled = false; }
  };
  function renderSite(r) {
    const [kLabel, kPri] = KEX[r.kex.status] || KEX.unknown;
    const v = r.versions, c = r.cert || {};
    const old = ["TLS 1.0", "TLS 1.1"].filter((k) => v[k]);
    const tiles = [
      ["Key exchange", kLabel, kPri, r.kex.status === "pq_supported" ? "X25519MLKEM768 accepted, not preferred" : (r.kex.group || "")],
      ["Protocol versions", ["TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"].filter((k) => v[k]).join(", ").replace(/TLS /g, "") || "none", old.length ? "P1" : (v["TLS 1.3"] ? "INFO" : "P1"), old.length ? `${old.join(" and ")} still accepted` : "TLS versions accepted"],
      ["Certificate", c.label || "unknown", c.pq ? "INFO" : "P2", c.signature ? `signed ${c.signature}${c.issuer ? " · " + c.issuer : ""}` : (c.error || "")],
    ];
    const order = { P1: 0, P2: 1, P3: 2, INFO: 3 };
    const fs = [...r.findings].sort((a, b) => order[a.priority] - order[b.priority]);
    $("siteOut").innerHTML = `
      <div class="site-meta"><div class="pqc-label">${esc(r.host)} · checked ${esc(r.checked_at || "")}</div>
        <button class="btn ghost sm" id="siteDl" type="button">Download .json</button></div>
      <div class="tiles">${tiles.map(([l, val, p, sub]) => `<div class="tile"><div class="label">${esc(l)}</div><div class="value"><i class="c-${p}" aria-hidden="true"></i>${esc(val)}</div><div class="sub">${esc(sub)}</div></div>`).join("")}</div>
      <div style="margin-top:18px">${fs.map((f) => `<div class="site-f"><div class="sev"><i class="c-${f.priority}" style="display:inline-block;width:9px;height:9px;margin-right:7px"></i>${f.priority === "INFO" ? "OK" : f.priority} <span class="muted" style="font-weight:400">${PRI[f.priority] === "Already PQC" ? "" : PRI[f.priority]}</span></div>
        <div><h3>${esc(f.title)}</h3><p>${esc(f.detail)}</p>${f.fix ? `<p class="fix"><strong>Fix:</strong> ${esc(f.fix)}</p>` : ""}</div></div>`).join("")}</div>`;
    $("siteOut").classList.remove("hidden");
    $("siteDl").onclick = () => download(`${r.host}-pqc-tls.json`, JSON.stringify(r, null, 2), "application/json");
  }
})();
