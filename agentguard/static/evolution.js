"use strict";

(() => {
  const root = document.getElementById("evolution-root");
  const error = document.getElementById("evolution-error");
  const refresh = document.getElementById("evolution-refresh");
  const propose = document.getElementById("evolution-propose");
  let csrf = window.AgentGuardCSRF || "";

  const text = value => value == null ? "" : String(value);
  function showError(value = "") { error.textContent = text(value); error.hidden = !value; }
  async function request(path, method = "GET", body = {}) {
    const options = {method, credentials: "same-origin", headers: {Accept: "application/json"}};
    if (method !== "GET") {
      options.headers["Content-Type"] = "application/json";
      options.headers["X-CSRF-Token"] = csrf;
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || `本地服务请求失败（${response.status}）`);
    return payload;
  }
  function tag(label, tone = "neutral") {
    const value = document.createElement("span");
    value.className = `pill ${tone}`;
    value.textContent = label;
    return value;
  }
  function sourceLabel(source) {
    const type = source.artifact_type === "traffic_analysis" ? "流量分析" : "日志研判";
    return `${type} · ${source.id} · ${(source.input_sha256 || source.raw_sha256 || "").slice(0, 12)}`;
  }
  function render(state) {
    root.replaceChildren();
    const stats = document.createElement("div");
    stats.className = "evolution-stats";
    for (const [label, key, tone] of [["待决策", "proposed", "orange"], ["已接受", "accepted", "teal"], ["已拒绝", "rejected", "neutral"], ["账本事件", "event_count", "blue"]]) {
      const item = document.createElement("div");
      item.className = "evaluation-stat";
      const value = key === "event_count" ? state.event_count : state.counts[key];
      item.innerHTML = `<span>${label}</span><strong>${value ?? "—"}</strong><small>${key === "event_count" ? (state.chain_valid ? "哈希链一致" : "哈希链异常") : "人工决策状态"}</small>`;
      stats.append(item);
    }
    root.append(stats);
    const guardrails = document.createElement("section");
    guardrails.className = "card evolution-guardrails";
    guardrails.innerHTML = "<div class='card-heading'><div><span class='section-kicker'>RSI SAFETY GATES</span><h2>固定的改进关卡</h2></div></div>";
    const list = document.createElement("ol");
    state.guardrails.forEach((item, index) => {
      const row = document.createElement("li");
      row.innerHTML = `<b>${String(index + 1).padStart(2, "0")}</b><span></span>`;
      row.querySelector("span").textContent = item;
      list.append(row);
    });
    guardrails.append(list);
    root.append(guardrails);
    if (state.recovery_notice) {
      const notice = document.createElement("div");
      notice.className = "info-banner warning";
      notice.textContent = state.recovery_notice;
      root.append(notice);
    }
    const section = document.createElement("section");
    section.className = "card evolution-candidates";
    section.innerHTML = "<div class='card-heading'><div><span class='section-kicker'>PROPOSAL BACKLOG</span><h2>改进候选</h2></div></div>";
    if (!state.candidates.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.innerHTML = "<strong>还没有候选</strong><p>点击“生成改进候选”，只会检查已经封存且通过校验的分析覆盖情况。</p>";
      section.append(empty);
    } else {
      const list = document.createElement("div");
      list.className = "evolution-candidate-list";
      state.candidates.forEach(item => {
        const row = document.createElement("article");
        row.className = "evolution-candidate";
        const header = document.createElement("div");
        header.className = "evolution-candidate-header";
        const title = document.createElement("div");
        title.append(tag(item.status === "proposed" ? "待人工决策" : item.status === "accepted" ? "已接受 · 待复测" : "已拒绝", item.status === "accepted" ? "teal" : item.status === "rejected" ? "neutral" : "orange"));
        const strong = document.createElement("h3"); strong.textContent = item.proposal.title; title.append(strong);
        header.append(title, tag(item.kind, "blue"));
        row.append(header);
        const reason = document.createElement("p"); reason.textContent = item.proposal.reason; row.append(reason);
        const action = document.createElement("p"); action.className = "evolution-action"; action.textContent = `下一步：${item.proposal.action}`; row.append(action);
        const source = document.createElement("small"); source.textContent = `来源：${sourceLabel(item.source)}`; row.append(source);
        if (item.decision) {
          const decision = document.createElement("p");
          decision.className = "evolution-decision";
          decision.textContent = `人工说明：${item.decision.note || "未填写"}；决策时间：${item.decision.decided_at}`;
          row.append(decision);
        } else {
          const actions = document.createElement("div"); actions.className = "evolution-actions";
          for (const [label, action, tone] of [["接受，进入复测", "accept", "button-primary"], ["拒绝", "reject", "button-secondary"]]) {
            const button = document.createElement("button"); button.className = `button ${tone}`; button.type = "button"; button.textContent = label;
            button.addEventListener("click", async () => {
              try {
                button.disabled = true;
                const note = window.prompt(action === "accept" ? "说明后续如何在冻结回放集验证（可留空）：" : "说明拒绝原因（可留空）：", "") || "";
                render(await request(`/api/evolution/candidates/${item.id}/${action}`, "POST", {note}));
              } catch (err) { showError(err.message); button.disabled = false; }
            });
            actions.append(button);
          }
          row.append(actions);
        }
        list.append(row);
      });
      section.append(list);
    }
    root.append(section);
  }
  async function load() {
    showError();
    if (!csrf) {
      const bootstrap = await fetch("/api/bootstrap", {credentials: "same-origin"}).then(response => response.json());
      csrf = bootstrap.csrf_token || "";
    }
    render(await request("/api/evolution"));
  }
  refresh.addEventListener("click", () => load().catch(err => showError(err.message)));
  propose.addEventListener("click", async () => {
    try {
      propose.disabled = true; showError();
      const result = await request("/api/evolution/proposals", "POST", {});
      render(result.status);
    } catch (err) { showError(err.message); } finally { propose.disabled = false; }
  });
  window.addEventListener("agentguard:ready", event => {
    csrf = event.detail?.csrf || "";
    if (location.hash === "#evolution") load().catch(err => showError(err.message));
  });
  document.querySelector('[data-page="evolution"]').addEventListener("click", () => {
    if (csrf) load().catch(err => showError(err.message));
  });
  if (location.hash === "#evolution") load().catch(err => showError(err.message));
})();
