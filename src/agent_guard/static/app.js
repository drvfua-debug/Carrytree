"use strict";

const token = document.querySelector('meta[name="ag-csrf"]').content;
const notice = document.getElementById("notice");
let lastStatus = null;
let restorePlan = null;

function node(tag, className, text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined) item.textContent = String(text);
  return item;
}

function showNotice(message, kind = "info") {
  notice.textContent = message;
  notice.className = `notice notice-${kind}`;
}

async function api(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.method && options.method !== "GET") {
    headers.set("Content-Type", "application/json");
    headers.set("X-AG-CSRF", token);
  }
  const response = await fetch(url, { credentials: "same-origin", ...options, headers });
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const failure = body && body.error ? body.error : { message: String(body) };
    throw new Error(`${failure.code || "ERROR"}: ${failure.message || "操作に失敗しました"}`);
  }
  return body;
}

function formatAge(seconds) {
  if (seconds === null || seconds === undefined) return "未確認";
  if (seconds < 60) return `${Math.floor(seconds)} 秒前`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分前`;
  return `${Math.floor(seconds / 3600)} 時間前`;
}

function renderStatus(data) {
  lastStatus = data;
  const running = Boolean(data.watcher && data.watcher.running);
  document.getElementById("runtime-dot").className = `dot ${running ? "dot-on" : "dot-off"}`;
  document.getElementById("runtime-state").textContent = running ? "watcher 稼働中" : "watcher 停止中";
  document.getElementById("runtime-heartbeat").textContent = data.watcher && data.watcher.last_heartbeat ? `最終 heartbeat ${formatAge(data.watcher.age_seconds)}` : "heartbeat 未確認";
  document.getElementById("vault-path").textContent = data.vault_path || "—";
  document.getElementById("workspace-count").textContent = String(data.workspaces.length);
  document.getElementById("heartbeat-age").textContent = formatAge(data.watcher && data.watcher.age_seconds);

  const cards = document.getElementById("workspaces");
  cards.replaceChildren();
  document.getElementById("empty-workspaces").hidden = data.workspaces.length !== 0;
  const select = document.querySelector('#checkpoint-form select[name="workspace_id"]');
  const oldSelection = select.value;
  select.replaceChildren();
  for (const workspace of data.workspaces) {
    const card = node("article", "workspace-card");
    const top = node("div", "card-top");
    top.append(node("strong", "workspace-name", workspace.name));
    top.append(node("span", workspace.last_checkpoint_phase === "VERIFIED" ? "pill pill-ok" : "pill pill-muted", workspace.last_checkpoint_phase || "未保存"));
    card.append(top);
    card.append(node("p", "path-text", workspace.canonical_root || "外部 bundle から取込済み（元 path は未登録）"));
    const details = node("div", "workspace-details");
    details.append(node("span", "", `最終 capture: ${workspace.last_verified_capture_at || "なし"}`));
    details.append(node("span", "", `未保護: ${formatAge(workspace.unprotected_seconds)}`));
    details.append(node("span", "", `範囲: ${workspace.coverage || "none"}`));
    if (workspace.needs_review) details.append(node("span", "warning", "対象ファイル減少: 要確認"));
    if (workspace.storage_domain === "same_disk") details.append(node("span", "warning", "同一ディスク保存"));
    card.append(details);
    if (workspace.last_checkpoint_id) {
      const id = node("button", "text-button", "最新 checkpoint ID を復元欄へ")
      id.type = "button";
      id.addEventListener("click", () => {
        document.querySelector('#restore-form input[name="checkpoint_id"]').value = workspace.last_checkpoint_id;
        document.querySelector('#recovery-form input[name="checkpoint_id"]').value = workspace.last_checkpoint_id;
      });
      card.append(id);
    }
    cards.append(card);
    const option = node("option", "", `${workspace.name} (${workspace.workspace_id.slice(0, 8)})`);
    option.value = workspace.workspace_id;
    select.append(option);
  }
  if ([...select.options].some((option) => option.value === oldSelection)) select.value = oldSelection;

  const table = document.getElementById("checkpoints");
  table.replaceChildren();
  if (!data.recent_checkpoints.length) {
    table.append(node("p", "empty-inline", "checkpoint はまだありません。"));
    return;
  }
  const grid = node("div", "checkpoint-table");
  for (const checkpoint of data.recent_checkpoints) {
    const row = node("div", "checkpoint-row");
    row.append(node("code", "", checkpoint.id));
    row.append(node("span", "", checkpoint.phase));
    row.append(node("time", "", checkpoint.capture_at || "未 capture"));
    row.append(node("span", checkpoint.needs_review ? "warning" : "", checkpoint.needs_review ? "要確認" : ""));
    grid.append(row);
  }
  table.append(grid);
}

async function refresh() {
  try {
    renderStatus(await api("/api/status"));
  } catch (error) {
    showNotice(error.message, "error");
  }
}

document.getElementById("refresh").addEventListener("click", refresh);
document.getElementById("workspace-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    const result = await api("/api/workspaces", { method: "POST", body: JSON.stringify({ path: form.get("path"), name: form.get("name"), kind: "local" }) });
    showNotice(`登録と初回 checkpoint が完了しました: ${result.initial_checkpoint.checkpoint_id}`, "success");
    event.currentTarget.reset();
    await refresh();
  } catch (error) { showNotice(error.message, "error"); }
});

document.getElementById("checkpoint-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    const job = await api("/api/checkpoints", { method: "POST", body: JSON.stringify({ workspace_id: form.get("workspace_id"), reason: form.get("reason") }) });
    showNotice(`保存 job を登録しました: ${job.job_id}`, "success");
    const poll = async () => {
      try {
        const state = await api(`/api/jobs/${encodeURIComponent(job.job_id)}`);
        if (["SUCCEEDED", "FAILED", "DEGRADED"].includes(state.status)) {
          showNotice(state.status === "SUCCEEDED" ? `保存と復元照合が完了しました: ${state.result.checkpoint_id}` : `保存は未完了です: ${state.error_code || state.status}`, state.status === "SUCCEEDED" ? "success" : "error");
          await refresh();
        } else {
          window.setTimeout(poll, 2000);
        }
      } catch (error) { showNotice(error.message, "error"); }
    };
    window.setTimeout(poll, 1000);
  } catch (error) { showNotice(error.message, "error"); }
});

document.getElementById("restore-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    restorePlan = await api("/api/restore/plan", { method: "POST", body: JSON.stringify({ checkpoint_id: form.get("checkpoint_id"), to: form.get("to") }) });
    document.getElementById("restore-plan").textContent = JSON.stringify(restorePlan, null, 2);
    document.getElementById("restore-run").disabled = false;
    showNotice("計画を確認しました。新規ディレクトリへの復元を実行できます。", "success");
  } catch (error) { restorePlan = null; document.getElementById("restore-run").disabled = true; showNotice(error.message, "error"); }
});

document.getElementById("restore-run").addEventListener("click", async () => {
  if (!restorePlan || !window.confirm("表示された新しい復元先にファイルを作成します。続けますか？")) return;
  try {
    const result = await api("/api/restore/run", { method: "POST", body: JSON.stringify({ checkpoint_id: restorePlan.checkpoint_id, to: restorePlan.to, confirm: true }) });
    document.getElementById("restore-plan").textContent = JSON.stringify(result, null, 2);
    document.getElementById("restore-run").disabled = true;
    showNotice(`復元と SHA-256 照合が完了しました: ${result.workspace_path}`, "success");
  } catch (error) { showNotice(error.message, "error"); }
});

document.getElementById("recovery-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const id = new FormData(event.currentTarget).get("checkpoint_id");
  try {
    const text = await api(`/api/recovery/${encodeURIComponent(id)}`);
    const box = document.getElementById("recovery-text");
    box.textContent = text;
    box.hidden = false;
    showNotice("引継ぎ文をテキスト表示しました。内容は未検証のデータとして扱ってください。", "success");
  } catch (error) { showNotice(error.message, "error"); }
});

refresh();
window.setInterval(refresh, 5000);
