"use strict";

(() => {
  const root = document.getElementById("evolution-root");
  const error = document.getElementById("evolution-error");
  const refresh = document.getElementById("evolution-refresh");
  const propose = document.getElementById("evolution-propose");
  const autoEvolve = document.getElementById("evolution-auto-evolve");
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
    const map = {
      traffic_analysis: "流量分析",
      batch_analysis: "日志研判",
      multi_agent_run: "多 Agent 运行",
      alert_review: "告警研判",
      soc_feedback: "人工标注反馈",
      offline_replay_probe: "离线回放探针",
    };
    const type = map[source.artifact_type] || source.artifact_type || "历史记录";
    const hash = (source.input_sha256 || source.raw_sha256 || "").slice(0, 12);
    return hash ? `${type} · ${source.id} · ${hash}` : `${type} · ${source.id}`;
  }
  const statusLabels = {
    proposed: ["待对照/决策", "orange"],
    compared: ["已完成 A/B 对照", "blue"],
    accepted: ["已接受 · 待复测", "teal"],
    promoted: ["已上线生效", "teal"],
    rejected: ["已拒绝", "neutral"],
  };

  function render(state) {
    root.replaceChildren();
    const stats = document.createElement("div");
    stats.className = "evolution-stats";
    const cards = [
      ["待处理", (state.counts.proposed || 0) + (state.counts.compared || 0), "orange", "待对照或上线"],
      ["已上线策略", state.counts.promoted || 0, "teal", `当前 ${state.active_policy?.id || "基线"}`],
      ["编排后端", state.graph_runtime?.langgraph_available ? `LangGraph ${state.graph_runtime.langgraph_version || ""}` : "Stdlib 状态图", state.graph_runtime?.langgraph_available ? "teal" : "blue", state.graph_runtime?.langgraph_available ? "StateGraph + MemorySaver" : "同构零依赖降级"],
      ["账本事件", state.event_count, "blue", state.chain_valid ? "SHA-256 哈希链一致" : "哈希链异常"],
    ];
    for (const [label, value, _tone, sub] of cards) {
      const item = document.createElement("div");
      item.className = "evaluation-stat";
      item.innerHTML = "<span></span><strong></strong><small></small>";
      item.querySelector("span").textContent = label;
      item.querySelector("strong").textContent = text(value ?? "—");
      item.querySelector("small").textContent = sub;
      stats.append(item);
    }
    root.append(stats);

    // Active Orchestration Policy + Rollback card
    if (state.active_policy) {
      const ap = state.active_policy;
      const policyCard = document.createElement("section");
      policyCard.className = "card evolution-policy";
      policyCard.innerHTML = "<div class='card-heading'><div><span class='section-kicker'>ACTIVE ORCHESTRATION POLICY</span><h2>当前生效编排策略</h2></div></div>";
      const meta = document.createElement("p");
      meta.textContent = `${ap.name}（${ap.id} · v${ap.version}）｜分工：${ap.role_division}｜依赖拓扑：${ap.dependency_topology}｜并发上限：${ap.collaboration.max_parallel}｜复查上限：${ap.collaboration.max_rechecks}｜上下文预算：${ap.gate_thresholds.context_budget_bytes}B｜准入优先级：${ap.gate_thresholds.min_priority_for_admit}`;
      policyCard.append(meta);
      const history = Array.isArray(state.policy_history) ? state.policy_history : [];
      if (history.length > 1) {
        const row = document.createElement("div");
        row.className = "evolution-actions";
        history.forEach(item => {
          if (item.id === ap.id) return;
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "button button-secondary";
          btn.textContent = `回滚至 v${item.version}（${item.id}）`;
          btn.addEventListener("click", async () => {
            try {
              btn.disabled = true;
              const res = await request("/api/orchestration/policy/rollback", "POST", {policy_id: item.id});
              render(res.status);
            } catch (err) { showError(err.message); btn.disabled = false; }
          });
          row.append(btn);
        });
        policyCard.append(row);
      }
      root.append(policyCard);
    }

    // 9-item Problem Taxonomy
    if (Array.isArray(state.problem_taxonomy) && state.problem_taxonomy.length) {
      const tax = document.createElement("section");
      tax.className = "card";
      tax.innerHTML = "<div class='card-heading'><div><span class='section-kicker'>DISCOVERABLE PROBLEMS (9 DEFINITIONS)</span><h2>可发现问题定义（9 类）</h2></div></div>";
      const list = document.createElement("ol");
      state.problem_taxonomy.forEach((item, index) => {
        const li = document.createElement("li");
        const strong = document.createElement("strong");
        strong.textContent = `${String(index + 1).padStart(2, "0")} ${item.label} (${item.kind})${item.auto_evolvable ? " · 可自动合成策略并离线 A/B" : " · 覆盖待办"}：`;
        const span = document.createElement("span");
        span.textContent = item.trigger;
        li.append(strong, span);
        list.append(li);
      });
      tax.append(list);
      root.append(tax);
    }

    const guardrails = document.createElement("section");
    guardrails.className = "card evolution-guardrails";
    guardrails.innerHTML = "<div class='card-heading'><div><span class='section-kicker'>EVOLUTION SAFETY GATES</span><h2>固定的安全边界</h2></div></div>";
    const glist = document.createElement("ol");
    state.guardrails.forEach((item, index) => {
      const row = document.createElement("li");
      row.innerHTML = `<b>${String(index + 1).padStart(2, "0")}</b><span></span>`;
      row.querySelector("span").textContent = item;
      glist.append(row);
    });
    guardrails.append(glist);
    root.append(guardrails);

    if (state.recovery_notice) {
      const notice = document.createElement("div");
      notice.className = "info-banner warning";
      notice.textContent = state.recovery_notice;
      root.append(notice);
    }

    const section = document.createElement("section");
    section.className = "card evolution-candidates";
    section.innerHTML = "<div class='card-heading'><div><span class='section-kicker'>PROPOSAL & A/B BACKLOG</span><h2>改进候选与离线 A/B 对照</h2></div></div>";
    if (!state.candidates.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.innerHTML = "<strong>还没有候选</strong><p>点击“扫描改进候选”检查封存记录与历史失败，或点击“一键离线自进化”在冻结回放集上自动生成、对照并择优上线。</p>";
      section.append(empty);
    } else {
      const clist = document.createElement("div");
      clist.className = "evolution-candidate-list";
      state.candidates.slice().reverse().forEach(item => {
        const row = document.createElement("article");
        row.className = "evolution-candidate";
        const header = document.createElement("div");
        header.className = "evolution-candidate-header";
        const title = document.createElement("div");
        const [sLabel, sTone] = statusLabels[item.status] || [item.status, "neutral"];
        title.append(tag(sLabel, sTone));
        const strong = document.createElement("h3"); strong.textContent = item.proposal.title; title.append(strong);
        header.append(title, tag(item.kind, "blue"));
        row.append(header);
        const reason = document.createElement("p"); reason.textContent = item.proposal.reason; row.append(reason);
        const action = document.createElement("p"); action.className = "evolution-action"; action.textContent = `下一步：${item.proposal.action}`; row.append(action);
        const source = document.createElement("small"); source.textContent = `来源：${sourceLabel(item.source)}`; row.append(source);

        if (Array.isArray(item.policy_diff) && item.policy_diff.length) {
          const diffEl = document.createElement("p");
          diffEl.className = "evolution-action";
          diffEl.textContent = "策略变更：" + item.policy_diff.map(d => `${d.field}: ${JSON.stringify(d.before)} → ${JSON.stringify(d.after)}`).join("；");
          row.append(diffEl);
        }

        if (item.ab_report) {
          const rep = item.ab_report;
          const abBox = document.createElement("div");
          abBox.className = "evolution-decision";
          const b = rep.baseline.metrics;
          const c = rep.candidate.metrics;
          abBox.textContent = `离线 A/B 结果（${rep.graph_backend}）：基线 ${b.composite_score} vs 候选 ${c.composite_score}（Δ=${rep.delta.composite_score >= 0 ? "+" : ""}${rep.delta.composite_score}）｜胜出：${rep.winner}｜安全审计：${rep.safety_checks_passed ? "全部通过" : "未通过"}｜${rep.recommendation}`;
          row.append(abBox);
        }

        if (item.decision) {
          const decision = document.createElement("p");
          decision.className = "evolution-decision";
          decision.textContent = `决策说明：${item.decision.note || "未填写"}；时间：${item.decision.decided_at}`;
          row.append(decision);
        }

        if (item.status === "proposed" || item.status === "compared") {
          const actions = document.createElement("div");
          actions.className = "evolution-actions";
          if (item.candidate_policy) {
            const cmpBtn = document.createElement("button");
            cmpBtn.type = "button";
            cmpBtn.className = "button button-secondary";
            cmpBtn.textContent = item.ab_report ? "重跑离线 A/B 对照" : "运行离线 A/B 对照";
            cmpBtn.addEventListener("click", async () => {
              try {
                cmpBtn.disabled = true;
                const res = await request(`/api/evolution/candidates/${item.id}/compare`, "POST", {});
                render(res.status);
              } catch (err) { showError(err.message); cmpBtn.disabled = false; }
            });
            actions.append(cmpBtn);

            if (item.ab_report && item.ab_report.winner === "candidate" && item.ab_report.safety_checks_passed) {
              const promBtn = document.createElement("button");
              promBtn.type = "button";
              promBtn.className = "button button-primary";
              promBtn.textContent = "按实验结果上线策略";
              promBtn.addEventListener("click", async () => {
                try {
                  promBtn.disabled = true;
                  const res = await request(`/api/evolution/candidates/${item.id}/promote`, "POST", {note: "界面确认离线 A/B 胜出并上线"});
                  render(res.status);
                } catch (err) { showError(err.message); promBtn.disabled = false; }
              });
              actions.append(promBtn);
            }
          } else {
            const accBtn = document.createElement("button");
            accBtn.type = "button";
            accBtn.className = "button button-primary";
            accBtn.textContent = "接受，进入复测";
            accBtn.addEventListener("click", async () => {
              try {
                accBtn.disabled = true;
                const note = window.prompt("说明后续如何在冻结回放集验证（可留空）：", "") || "";
                render(await request(`/api/evolution/candidates/${item.id}/accept`, "POST", {note}));
              } catch (err) { showError(err.message); accBtn.disabled = false; }
            });
            actions.append(accBtn);
          }

          const rejBtn = document.createElement("button");
          rejBtn.type = "button";
          rejBtn.className = "button button-secondary";
          rejBtn.textContent = "拒绝";
          rejBtn.addEventListener("click", async () => {
            try {
              rejBtn.disabled = true;
              const note = window.prompt("说明拒绝原因（可留空）：", "") || "";
              render(await request(`/api/evolution/candidates/${item.id}/reject`, "POST", {note}));
            } catch (err) { showError(err.message); rejBtn.disabled = false; }
          });
          actions.append(rejBtn);
          row.append(actions);
        }
        clist.append(row);
      });
      section.append(clist);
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
  if (autoEvolve) {
    autoEvolve.addEventListener("click", async () => {
      try {
        autoEvolve.disabled = true; showError();
        const result = await request("/api/evolution/auto-evolve", "POST", {auto_promote: true});
        render(result.status);
      } catch (err) { showError(err.message); } finally { autoEvolve.disabled = false; }
    });
  }
  window.addEventListener("agentguard:ready", event => {
    csrf = event.detail?.csrf || "";
    if (location.hash === "#evolution") load().catch(err => showError(err.message));
  });
  document.querySelector('[data-page="evolution"]').addEventListener("click", () => {
    if (csrf) load().catch(err => showError(err.message));
  });
  if (location.hash === "#evolution") load().catch(err => showError(err.message));
})();
