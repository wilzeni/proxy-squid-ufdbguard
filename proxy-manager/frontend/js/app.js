const UPDATE_INTERVAL = 10000;

const SERVICES = [
    "squid",
    "ufdbguard",
    "winbind",
    "samba"
];


// ============================================================
// DASHBOARD - SERVICOS
// ============================================================

function updateServiceCard(service, status) {
    const element = document.getElementById(`status-${service}`);

    if (!element) {
        return;
    }

    element.classList.remove(
        "status-active",
        "status-inactive",
        "status-unknown"
    );

    if (status === "active") {
        element.textContent = "Ativo";
        element.classList.add("status-active");

    } else if (status === "inactive" || status === "failed") {
        element.textContent = "Inativo";
        element.classList.add("status-inactive");

    } else {
        element.textContent = "Desconhecido";
        element.classList.add("status-unknown");
    }
}


// ============================================================
// DASHBOARD - METRICAS
// ============================================================

function updateGauge(name, percent) {
    const gauge = document.getElementById(`gauge-${name}`);
    const value = document.getElementById(`metric-${name}`);

    if (!gauge || !value) {
        return;
    }

    const number = Number(percent);

    if (!Number.isFinite(number)) {
        value.textContent = "--";
        gauge.style.setProperty("--gauge-value", 0);
        return;
    }

    const usage = Math.max(0, Math.min(100, number));

    let color = "#19a775";

    if (usage >= 80) {
        color = "#dc524b";
    } else if (usage >= 60) {
        color = "#e7a23d";
    }

    gauge.style.setProperty("--gauge-value", usage);
    gauge.style.setProperty("--gauge-color", color);

    value.textContent =
        `${usage.toLocaleString("pt-BR", {
            minimumFractionDigits: 1,
            maximumFractionDigits: 1
        })}%`;
}

function formatGiB(bytes) {
    const gib = bytes / (1024 ** 3);

    return `${gib.toLocaleString("pt-BR", {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2
    })} GiB`;
}

function formatUptime(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);

    return `${days}d ${hours}h ${minutes}min`;
}

function updateMetrics(data) {
    updateGauge("cpu", data.cpu.percent);
    updateGauge("memory", data.memory.percent);
    updateGauge("root", data.disks.root.percent);
    updateGauge("var", data.disks.var.percent);

    document.getElementById("memory-used").textContent =
        formatGiB(data.memory.used);

    document.getElementById("memory-available").textContent =
        formatGiB(data.memory.available);

    document.getElementById("swap-usage").textContent =
        `${data.memory.swap_percent.toFixed(1)}%`;

    document.getElementById("uptime").textContent =
        formatUptime(data.uptime_seconds);
}


// ============================================================
// REQUISICOES HTTP
// ============================================================

async function fetchJSON(url, timeoutMs = 5000) {
    const response = await fetch(url, {
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs)
    });

    if (!response.ok) {
        throw new Error(`HTTP ${response.status} em ${url}`);
    }

    return response.json();
}


// ============================================================
// ATUALIZACAO DO DASHBOARD
// ============================================================

async function updateDashboard() {
    try {
        const [statusData, metricsData] = await Promise.all([
            fetchJSON("/api/status"),
            fetchJSON("/api/metrics")
        ]);

        for (const service of SERVICES) {
            updateServiceCard(
                service,
                statusData.services?.[service] ?? "unknown"
            );
        }

        updateMetrics(metricsData);

        const now = new Date();

        document.getElementById("last-update").textContent =
            `Atualizado às ${now.toLocaleTimeString("pt-BR")}`;

    } catch (error) {
        console.error("Erro ao atualizar dashboard:", error);

        for (const service of SERVICES) {
            updateServiceCard(service, "unknown");
        }

        for (const name of ["cpu", "memory", "root", "var"]) {
            updateGauge(name, NaN);
        }

        for (const id of [
            "memory-used",
            "memory-available",
            "swap-usage",
            "uptime"
        ]) {
            document.getElementById(id).textContent = "--";
        }

        document.getElementById("last-update").textContent =
            "Falha ao atualizar dados";
    }
}


// ============================================================
// NAVEGACAO
// ============================================================

let activePage = "dashboard";

function showPage() {
    const requested = window.location.hash.slice(1);

    activePage = ["dashboard", "squid", "ufdbguard"].includes(requested)
        ? requested
        : "dashboard";

    for (const page of ["dashboard", "squid", "ufdbguard"]) {
        document.getElementById(`page-${page}`).hidden =
            activePage !== page;
    }

    for (const link of document.querySelectorAll(
        ".menu-item[data-page]"
    )) {
        const selected = link.dataset.page === activePage;

        link.classList.toggle("active", selected);

        if (selected) {
            link.setAttribute("aria-current", "page");
        } else {
            link.removeAttribute("aria-current");
        }
    }
}


// ============================================================
// METRICAS DO SQUID
// ============================================================

const squidNumber = (value) =>
    Number(value).toLocaleString("pt-BR");

function setSquidValue(id, text) {
    document.getElementById(id).textContent = text;
}

function setSquidProgress(prefix, current, maximum) {
    const percent = maximum > 0
        ? Math.max(0, Math.min(100, (current / maximum) * 100))
        : 0;

    document.getElementById(`${prefix}-fill`).style.width =
        `${percent}%`;

    document.getElementById(`${prefix}-progress`).setAttribute(
        "aria-valuenow",
        String(Math.round(percent))
    );
}

function updateHelper(prefix, info) {
    if (!info) {
        setSquidValue(`${prefix}-value`, "--");
        setSquidValue(`${prefix}-detail`, "Dados indisponíveis");
        setSquidProgress(prefix, 0, 1);
        return;
    }

    setSquidValue(
        `${prefix}-value`,
        `${squidNumber(info.active)} / ${squidNumber(info.maximum)}`
    );

    setSquidValue(
        `${prefix}-detail`,
        `${squidNumber(info.shutting_down)} encerrando • fila: ${squidNumber(info.queue)}`
    );

    setSquidProgress(prefix, info.active, info.maximum);
}

function updateSquidCards(data) {
    updateHelper("squid-kerberos", data.kerberos);
    updateHelper("squid-redirectors", data.redirectors);

    if (data.file_descriptors) {
        const fd = data.file_descriptors;

        setSquidValue(
            "squid-fds-value",
            `${squidNumber(fd.used)} / ${squidNumber(fd.maximum)}`
        );

        const percent = fd.maximum > 0
            ? (fd.used / fd.maximum) * 100
            : 0;

        setSquidValue(
            "squid-fds-detail",
            `${percent.toFixed(1).replace(".", ",")}% em utilização`
        );

        setSquidProgress(
            "squid-fds",
            fd.used,
            fd.maximum
        );

    } else {
        setSquidValue("squid-fds-value", "--");
        setSquidValue("squid-fds-detail", "Dados indisponíveis");
        setSquidProgress("squid-fds", 0, 1);
    }

    if (data.active_clients_5m) {
        const clients = data.active_clients_5m;

        setSquidValue(
            "squid-clients-value",
            `${clients.complete ? "" : "≥ "}${squidNumber(clients.count)}`
        );

        setSquidValue(
            "squid-clients-detail",
            clients.complete
                ? "IPs distintos identificados no access.log"
                : "Contagem parcial: limite de leitura atingido"
        );

    } else {
        setSquidValue("squid-clients-value", "--");
        setSquidValue(
            "squid-clients-detail",
            "Dados indisponíveis"
        );
    }
}

async function updateSquid() {
    const label = document.getElementById("squid-last-update");

    try {
        const data = await fetchJSON("/api/squid", 20000);

        updateSquidCards(data);

        label.textContent = Object.keys(data.errors ?? {}).length
            ? "Atualização parcial: alguns indicadores indisponíveis"
            : `Atualizado às ${new Date().toLocaleTimeString("pt-BR")}`;

    } catch (error) {
        console.error("Erro ao atualizar Squid:", error);

        updateSquidCards({});

        label.textContent = "Falha ao atualizar dados";
    }
}


// ============================================================
// MONITORAMENTO UFDBGUARD
// ============================================================

async function updateUfdbGuard() {
    const element = document.getElementById("ufdb-service-state");
    const label = document.getElementById("ufdb-last-update");

    try {
        const data = await fetchJSON("/api/status", 10000);
        const status = data.services?.ufdbguard ?? "unknown";

        element.classList.remove(
            "status-active",
            "status-inactive",
            "status-unknown"
        );

        if (status === "active") {
            element.textContent = "Ativo";
            element.classList.add("status-active");

        } else if (status === "inactive" || status === "failed") {
            element.textContent = "Inativo";
            element.classList.add("status-inactive");

        } else {
            element.textContent = "Desconhecido";
            element.classList.add("status-unknown");
        }

        label.textContent =
            `Atualizado às ${new Date().toLocaleTimeString("pt-BR")}`;

    } catch (error) {
        console.error("Erro ao atualizar ufdbGuard:", error);

        element.textContent = "Desconhecido";
        element.classList.remove(
            "status-active",
            "status-inactive"
        );
        element.classList.add("status-unknown");

        label.textContent = "Falha ao atualizar dados";
    }
}


// ============================================================
// ATUALIZACAO AUTOMATICA
// ============================================================

const pendingUpdates = {
    dashboard: null,
    squid: null,
    ufdbguard: null
};

function refreshPage(page) {
    if (pendingUpdates[page]) {
        return pendingUpdates[page];
    }

    const task = page === "squid"
        ? updateSquid()
        : page === "ufdbguard"
            ? updateUfdbGuard()
            : updateDashboard();

    pendingUpdates[page] = task;

    void task.finally(() => {
        if (pendingUpdates[page] === task) {
            pendingUpdates[page] = null;
        }
    });

    return task;
}

function navigateAndRefresh() {
    showPage();
    void refreshPage(activePage);
}

window.addEventListener("hashchange", navigateAndRefresh);

navigateAndRefresh();

setInterval(() => {
    void refreshPage(activePage);
}, UPDATE_INTERVAL);


// ============================================================
// EDITOR DE CONFIGURACAO DO SQUID
// ============================================================

const squidConfigToggle =
    document.getElementById("squid-config-toggle");

const squidConfigPanel =
    document.getElementById("squid-config-panel");

const squidConfigReload =
    document.getElementById("squid-config-reload");

const squidConfigCode =
    document.getElementById("squid-config-code");

const squidConfigStatus =
    document.getElementById("squid-config-status");

const squidConfigEdit =
    document.getElementById("squid-config-edit");

const squidConfigReadonly =
    document.getElementById("squid-config-readonly");

const squidConfigEditPanel =
    document.getElementById("squid-config-edit-panel");

const squidConfigTextarea =
    document.getElementById("squid-config-textarea");

const squidConfigCancel =
    document.getElementById("squid-config-cancel");

const squidConfigDraftInfo =
    document.getElementById("squid-config-draft-info");

const squidConfigMeta =
    document.getElementById("squid-config-meta");

const squidConfigSave =
    document.getElementById("squid-config-save");

const squidConfigApply =
    document.getElementById("squid-config-apply");


// ============================================================
// ESTADO DO EDITOR
// ============================================================

let configRollbackBusy = false;
let squidConfigPending = null;
let squidConfigOriginal = null;
let squidConfigOriginalSha256 = null;
let squidConfigEditing = false;
let squidConfigOperationPending = false;

// Hash da ultima alteracao gravada pelo painel.
// Fica somente na memoria do navegador.
let squidConfigPendingApplySha256 = null;
let squidConfigStagedContent = null;
let squidConfigStagedSha256 = null;


// ============================================================
// CONTROLES DOS BOTOES
// ============================================================

function hasUnsavedSquidChanges() {
    const base = squidConfigStagedContent ?? squidConfigOriginal;

    return squidConfigEditing && base !== null &&
        squidConfigTextarea.value !== base;
}

function updateSquidControlState() {
    const busy =
        squidConfigPending !== null || squidConfigOperationPending;

    const canEdit =
        squidConfigOriginal !== null &&
        squidConfigOriginalSha256 !== null;

    const staged =
        squidConfigStagedContent !== null &&
        squidConfigStagedSha256 === squidConfigOriginalSha256;

    const retryReload =
        !staged &&
        squidConfigOriginalSha256 !== null;

    squidConfigToggle.disabled = squidConfigOperationPending;
    squidConfigEdit.disabled = busy || squidConfigEditing || !canEdit;
    squidConfigEdit.style.display = squidConfigEditing ? "none" : "";

    squidConfigReload.disabled = busy;
    squidConfigCancel.disabled = squidConfigOperationPending;
    squidConfigTextarea.readOnly = squidConfigOperationPending;

    squidConfigSave.disabled =
        busy || !canEdit || !hasUnsavedSquidChanges();

    squidConfigSave.title =
        "Atualizar apenas a prévia do rascunho";

    squidConfigApply.style.display =
        (staged || retryReload) && !squidConfigEditing
            ? ""
            : "none";

    squidConfigApply.disabled =
        busy || squidConfigEditing || !(staged || retryReload);

    squidConfigApply.textContent = staged
        ? "Gravar e recarregar Squid"
        : "Aplicar arquivo atual";

    squidConfigApply.title = staged
        ? "Gravar o arquivo e solicitar reload após confirmação"
        : "Aplicar somente a configuração gravada no disco";

    document.getElementById("squid-config-rollback").disabled =
        configRollbackBusy || busy || squidConfigEditing || !canEdit || staged;
}


// ============================================================
// RASCUNHO
// ============================================================

function updateSquidDraftInfo() {
    const text = squidConfigTextarea.value;

    const count =
        text.split("\n").length -
        (text.endsWith("\n") ? 1 : 0);

    const state = hasUnsavedSquidChanges()
        ? "Alterações no editor"
        : squidConfigStagedContent !== null
            ? "Rascunho preparado, ainda não gravado"
            : "Sem alterações";

    squidConfigDraftInfo.textContent =
        `${count} linhas • ${state} • Somente no navegador`;

    updateSquidControlState();
}

function exitSquidEditMode() {
    squidConfigEditing = false;
    squidConfigEditPanel.hidden = true;
    squidConfigReadonly.hidden = false;

    squidConfigEdit.textContent = "Editar configuração";

    squidConfigMeta.textContent =
        squidConfigStagedContent !== null
            ? "Rascunho local • Ainda não gravado no servidor"
            : (
                squidConfigMeta.dataset.readonlyLabel ||
                "Somente leitura"
            );

    squidConfigTextarea.value = "";
    updateSquidControlState();
}

function confirmDiscardSquidChanges() {
    return !hasUnsavedSquidChanges() ||
        window.confirm(
            "Descartar as alterações não salvas do editor?"
        );
}


// ============================================================
// VISUALIZACAO DO SQUID.CONF
// ============================================================

function renderSquidConfig(content) {
    const fragment = document.createDocumentFragment();
    const lines = content.split("\n");

    if (
        lines.length > 1 &&
        lines[lines.length - 1] === ""
    ) {
        lines.pop();
    }

    lines.forEach((text, index) => {
        const row = document.createElement("div");
        row.className = "config-code-line";

        const number = document.createElement("span");
        number.className = "config-line-number";
        number.textContent = String(index + 1);
        number.setAttribute("aria-hidden", "true");

        const code = document.createElement("span");
        code.className = "config-line-text";
        code.textContent = text || " ";

        row.append(number, code);
        fragment.append(row);
    });

    squidConfigCode.replaceChildren(fragment);
}


// ============================================================
// CARREGAR CONFIGURACAO
// ============================================================

async function loadSquidConfig() {
    if (squidConfigPending) {
        return squidConfigPending;
    }

    squidConfigStatus.textContent = "Carregando configuração...";

    squidConfigReload.disabled = true;
    squidConfigEdit.disabled = true;

    const task = (async () => {
        try {
            const data = await fetchJSON(
                "/api/squid/config",
                10000
            );

            if (
                typeof data.content !== "string" ||
                data.readonly !== true
            ) {
                throw new Error(
                    "Resposta inesperada da API de configuração"
                );
            }

            if (
                typeof data.sha256 !== "string" ||
                !/^[a-f0-9]{64}$/.test(data.sha256)
            ) {
                throw new Error(
                    "SHA-256 inválido na resposta do servidor"
                );
            }

            squidConfigOriginal = data.content;
            squidConfigOriginalSha256 = data.sha256;
            squidConfigStagedContent = null;
            squidConfigStagedSha256 = null;

            // Se o servidor tiver outra versao, a
            // aplicacao pendente anterior e descartada.
            if (squidConfigPendingApplySha256 !== data.sha256) {
                squidConfigPendingApplySha256 = null;
            }

            if (!squidConfigPanel.hidden) {
                renderSquidConfig(data.content);
            }

            document.getElementById(
                "squid-config-path"
            ).textContent = data.path;

            squidConfigMeta.dataset.readonlyLabel =
                `${data.lines} linhas • ` +
                `${Number(data.size_bytes).toLocaleString("pt-BR")} bytes • ` +
                "Somente leitura";

            squidConfigMeta.textContent =
                squidConfigMeta.dataset.readonlyLabel;

            squidConfigStatus.textContent =
                "Arquivo carregado com sucesso.";

        } catch (error) {
            console.error("Erro ao ler squid.conf:", error);

            squidConfigOriginal = null;
            squidConfigOriginalSha256 = null;
            squidConfigPendingApplySha256 = null;
            squidConfigStagedContent = null;
            squidConfigStagedSha256 = null;

            squidConfigCode.replaceChildren();

            squidConfigStatus.textContent =
                "Não foi possível carregar o squid.conf.";
        }
    })();

    squidConfigPending = task;

    try {
        await task;

    } finally {
        squidConfigPending = null;
        updateSquidControlState();
    }
}


// ============================================================
// NAVEGACAO DO EDITOR
// ============================================================

squidConfigToggle.addEventListener("click", () => {
    if (squidConfigOperationPending) {
        return;
    }

    if (
        squidConfigEditing &&
        !confirmDiscardSquidChanges()
    ) {
        return;
    }

    if (squidConfigEditing) {
        exitSquidEditMode();
    }

    const opening = squidConfigPanel.hidden;

    squidConfigPanel.hidden = !opening;

    squidConfigToggle.setAttribute(
        "aria-expanded",
        String(opening)
    );

    squidConfigToggle.textContent = opening
        ? "Ocultar configuração"
        : "Visualizar configuração";

    if (opening) {
        if (squidConfigStagedContent !== null) {
            renderSquidConfig(squidConfigStagedContent);

            squidConfigMeta.textContent =
                "Rascunho local • Ainda não gravado no servidor";

            squidConfigStatus.textContent =
                "Rascunho preservado. Gravar e recarregar Squid para concluir.";

            updateSquidControlState();
        } else {
            void loadSquidConfig();
        }
    } else {
        squidConfigCode.replaceChildren();
    }
});

squidConfigReload.addEventListener("click", () => {
    if (
        squidConfigPanel.hidden ||
        squidConfigPending ||
        squidConfigOperationPending
    ) {
        return;
    }

    if (squidConfigEditing) {
        if (!window.confirm(
            "Recarregar o squid.conf do servidor? " +
            "O rascunho atual será descartado."
        )) {
            return;
        }

        exitSquidEditMode();
    }

    void loadSquidConfig();
});

squidConfigEdit.addEventListener("click", () => {
    if (
        squidConfigPending ||
        squidConfigOperationPending ||
        squidConfigOriginal === null ||
        squidConfigPanel.hidden ||
        squidConfigEditing
    ) {
        return;
    }

    squidConfigEditing = true;
    squidConfigTextarea.value = squidConfigStagedContent ?? squidConfigOriginal;

    squidConfigReadonly.hidden = true;
    squidConfigEditPanel.hidden = false;

    squidConfigEdit.textContent = "Editando rascunho";

    squidConfigMeta.textContent =
        "Rascunho local • Sem gravação no servidor";

    squidConfigStatus.textContent =
        "Você está editando o rascunho. " +
        "Nenhuma alteração foi enviada ao servidor.";

    updateSquidDraftInfo();
    squidConfigTextarea.focus();
});

squidConfigTextarea.addEventListener(
    "input",
    updateSquidDraftInfo
);

squidConfigTextarea.addEventListener(
    "keydown",
    (event) => {
        if (
            event.key !== "Tab" ||
            event.shiftKey
        ) {
            return;
        }

        event.preventDefault();

        const start =
            squidConfigTextarea.selectionStart;

        const end =
            squidConfigTextarea.selectionEnd;

        squidConfigTextarea.setRangeText(
            "    ",
            start,
            end,
            "end"
        );

        updateSquidDraftInfo();
    }
);

squidConfigCancel.addEventListener("click", () => {
    if (
        squidConfigOperationPending ||
        !confirmDiscardSquidChanges()
    ) {
        return;
    }

    exitSquidEditMode();

    squidConfigStatus.textContent =
        "Edição cancelada. Nenhuma alteração foi enviada ao servidor.";
});


// ============================================================
// CLIENTE HTTP ADMINISTRATIVO
// ============================================================

// Only the exact negative contract proves this request never acquired the lock.
function isConfirmedAdminBusy(status, data) {
    const negative = ["ok", "operation_started", "status_uncertain", "recovery_required",
        "retry_allowed", "saved", "created", "deleted", "restored", "applied",
        "reload_requested", "reload_executed"];
    return status === 503 && data !== null && typeof data === "object" &&
        !Array.isArray(data) && Object.keys(data).length === negative.length + 2 &&
        data.lock_busy === true && data.error === "Bloqueio administrativo ocupado; operacao nao iniciada." &&
        negative.every(field => Object.hasOwn(data, field) && data[field] === false);
}

function assertAdminReply(status, data) {
    if (!data || typeof data !== "object" || Array.isArray(data) || typeof data.ok !== "boolean") {
        throw new Error("Resposta administrativa inválida. Verifique o servidor antes de repetir.");
    }
    if (Object.hasOwn(data, "lock_busy") && !isConfirmedAdminBusy(status, data)) {
        throw new Error("Resultado administrativo inconsistente. Verifique o servidor antes de repetir.");
    }
    if (data.status_uncertain || data.recovery_required) {
        throw new Error("Resultado não confirmado ou recuperação necessária. Verifique o servidor antes de repetir.");
    }
}

async function postSquidAdmin(url, payload) {
    const response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(45000)
    });

    let result;

    try {
        result = await response.json();

    } catch {
        throw new Error(
            `Resposta inválida do servidor (HTTP ${response.status}).`
        );
    }

    assertAdminReply(response.status, result);

    if (
        !response.ok ||
        result.ok !== true
    ) {
        const message =
            (
                typeof result.error === "string" &&
                result.error
            ) ||
            (
                typeof result.detail === "string" &&
                result.detail
            ) ||
            `HTTP ${response.status}`;

        const error = new Error(message);

        error.httpStatus = response.status;
        error.result = result;

        throw error;
    }

    return result;
}


// ============================================================
// ATUALIZAR RASCUNHO - SOMENTE NO NAVEGADOR
// ============================================================

squidConfigSave.addEventListener("click", () => {
    if (
        squidConfigOperationPending ||
        squidConfigPending ||
        !hasUnsavedSquidChanges() ||
        !squidConfigOriginalSha256
    ) {
        return;
    }

    const content = squidConfigTextarea.value;

    if (content === squidConfigOriginal) {
        squidConfigStagedContent = null;
        squidConfigStagedSha256 = null;
    } else {
        squidConfigStagedContent = content;
        squidConfigStagedSha256 = squidConfigOriginalSha256;
    }

    renderSquidConfig(content);
    exitSquidEditMode();

    squidConfigStatus.textContent =
        squidConfigStagedContent !== null
            ? "Rascunho atualizado. Ainda não foi gravado no servidor. " +
              "Clique em 'Gravar e recarregar Squid' para concluir."
            : "Rascunho igual ao arquivo atual; nenhuma gravação necessária.";
});


// ============================================================
// GRAVAR E RECARREGAR SQUID - UMA CONFIRMACAO
// ============================================================

squidConfigApply.addEventListener("click", async () => {
    const staged =
        squidConfigStagedContent !== null &&
        squidConfigStagedSha256 === squidConfigOriginalSha256;

    const retryReload =
        !staged &&
        squidConfigOriginalSha256 !== null;

    if (
        squidConfigOperationPending ||
        squidConfigPending ||
        squidConfigEditing ||
        !(staged || retryReload)
    ) {
        return;
    }

    const confirmed = window.confirm(
        staged
            ? "Gravar a configuração em /etc/squid/squid.conf e recarregar " +
              "o Squid? A sintaxe será validada antes de gravar. " +
              "A versão anterior será preservada se houver alteração."
            : "Aplicar a configuração atual do disco ao Squid?"
    );

    if (!confirmed) {
        return;
    }

    squidConfigOperationPending = true;
    updateSquidControlState();

    let diskSaved = false;

    try {
        // Primeira etapa: gravar o squid.conf.
        if (staged) {
            squidConfigStatus.textContent =
                "Validando e gravando squid.conf...";

            const content = squidConfigStagedContent;

            const result = await postSquidAdmin(
                "/api/squid/config/save",
                {
                    content,
                    expected_sha256: squidConfigStagedSha256
                }
            );

            if (
                typeof result.sha256 !== "string" ||
                !/^[a-f0-9]{64}$/.test(result.sha256) ||
                (
                    result.saved !== true &&
                    result.unchanged !== true
                )
            ) {
                throw new Error(
                    "Resposta de gravação inconclusiva. " +
                    "Verifique o arquivo no servidor."
                );
            }

            diskSaved = true;

            squidConfigOriginal = content;
            squidConfigOriginalSha256 = result.sha256;
            squidConfigPendingApplySha256 = result.sha256;

            squidConfigStagedContent = null;
            squidConfigStagedSha256 = null;

            renderSquidConfig(content);

            const lineCount =
                content.split("\n").length -
                (content.endsWith("\n") ? 1 : 0);

            const bytes =
                new TextEncoder().encode(content).length;

            squidConfigMeta.dataset.readonlyLabel =
                `${lineCount} linhas • ` +
                `${bytes.toLocaleString("pt-BR")} bytes • ` +
                "Somente leitura";

            squidConfigMeta.textContent =
                squidConfigMeta.dataset.readonlyLabel;
        }

        squidConfigPendingApplySha256 = squidConfigOriginalSha256;

        // Segunda etapa: aplicar a configuracao gravada.
        squidConfigStatus.textContent =
            "Arquivo gravado. Solicitando reload do Squid...";

        const apply = await postSquidAdmin(
            "/api/squid/config/apply",
            {
                expected_sha256: squidConfigPendingApplySha256
            }
        );

        if (
            apply.reload_succeeded !== true ||
            apply.squid_active !== true
        ) {
            throw new Error(
                "O reload não foi confirmado. " +
                "Verifique o estado do Squid."
            );
        }

        squidConfigPendingApplySha256 = null;

        squidConfigStatus.textContent =
            "Configuração gravada e reload solicitado com sucesso. " +
            "Squid ativo.";

    } catch (error) {
        console.error(
            "Falha ao gravar/recarregar squid.conf:",
            error
        );

        if (isConfirmedAdminBusy(error.httpStatus, error.result)) {
            squidConfigStatus.textContent = diskSaved || retryReload
                ? "Bloqueio administrativo ocupado. Reload não iniciado nesta solicitação. Verifique o estado antes de tentar novamente."
                : "Bloqueio administrativo ocupado. Gravação não iniciada. Rascunho preservado; confira a versão antes de repetir.";
        } else if (diskSaved || retryReload) {
            squidConfigStatus.textContent =
                "O arquivo foi gravado, mas o reload não foi confirmado: " +
                `${error.message}. Verifique o Squid antes de repetir.`;

        } else if (error.httpStatus === 409) {
            squidConfigStatus.textContent =
                "Conflito: squid.conf mudou no servidor. " +
                "Rascunho preservado; revise antes de tentar novamente.";

        } else if (error.httpStatus === 422) {
            squidConfigStatus.textContent =
                `Configuração rejeitada na validação: ${error.message}. ` +
                "Rascunho preservado.";

        } else if (error.httpStatus === 503) {
            squidConfigStatus.textContent =
                "Operação indisponível (HTTP 503). " +
                "Rascunho preservado; verifique o estado antes de repetir.";

        } else {
            squidConfigStatus.textContent =
                `Gravação não confirmada: ${error.message}. ` +
                "Rascunho preservado; confira o arquivo no servidor.";
        }

    } finally {
        squidConfigOperationPending = false;
        updateSquidControlState();
    }
});


// ============================================================
// INICIALIZACAO E PROTECAO DO RASCUNHO
// ============================================================

updateSquidControlState();

window.addEventListener("beforeunload", (event) => {
    if (
        !hasUnsavedSquidChanges() &&
        squidConfigStagedContent === null
    ) {
        return;
    }

    event.preventDefault();
    event.returnValue = "";
});




// ============================================================
// UFDBGUARD - VISUALIZADOR DE CONFIGURACAO
// ============================================================

const ufdbConfigToggle =
    document.getElementById("ufdb-config-toggle");

const ufdbConfigPanel =
    document.getElementById("ufdb-config-panel");

const ufdbConfigCode =
    document.getElementById("ufdb-config-code");

const ufdbConfigStatus =
    document.getElementById("ufdb-config-status");

const ufdbConfigMeta =
    document.getElementById("ufdb-config-meta");

const ufdbConfigPath =
    document.getElementById("ufdb-config-path");

let ufdbConfigPending = null;
let ufdbConfigOriginal = null;
let ufdbConfigOriginalSha256 = null;


// ============================================================
// EXIBIR LINHAS DO UFDBGUARD.CONF
// ============================================================

function renderUfdbConfig(content) {
    const fragment = document.createDocumentFragment();
    const lines = content.split("\n");

    if (
        lines.length > 1 &&
        lines[lines.length - 1] === ""
    ) {
        lines.pop();
    }

    lines.forEach((text, index) => {
        const row = document.createElement("div");
        row.className = "config-code-line";

        const number = document.createElement("span");
        number.className = "config-line-number";
        number.textContent = String(index + 1);
        number.setAttribute("aria-hidden", "true");

        const code = document.createElement("span");
        code.className = "config-line-text";
        code.textContent = text || " ";

        row.append(number, code);
        fragment.append(row);
    });

    ufdbConfigCode.replaceChildren(fragment);
}


// ============================================================
// CARREGAR CONFIGURACAO UFDBGUARD
// ============================================================

async function loadUfdbConfig() {
    if (ufdbConfigPending) {
        return ufdbConfigPending;
    }

    ufdbConfigToggle.disabled = true;

    ufdbConfigStatus.textContent =
        "Carregando configuração...";

    const task = (async () => {
        try {
            const data = await fetchJSON(
                "/api/ufdbguard/config",
                10000
            );

            if (
                typeof data.content !== "string" ||
                data.readonly !== true ||
                typeof data.path !== "string" ||
                !Number.isInteger(data.lines) ||
                !Number.isInteger(data.size_bytes)
            ) {
                throw new Error(
                    "Resposta inesperada da API ufdbGuard."
                );
            }

            if (
                typeof data.sha256 !== "string" ||
                !/^[a-f0-9]{64}$/.test(data.sha256)
            ) {
                throw new Error(
                    "SHA-256 inválido na resposta do servidor."
                );
            }

            ufdbConfigOriginal = data.content;
            ufdbConfigOriginalSha256 = data.sha256;
            ufdbConfigDraftContent = null;

            if (
                ufdbConfigPendingApplySha256 !== data.sha256
            ) {
                ufdbConfigPendingApplySha256 = null;
            }

            ufdbConfigPath.textContent = data.path;

            ufdbConfigMeta.textContent =
                `${data.lines} linhas • ` +
                `${data.size_bytes.toLocaleString("pt-BR")} bytes • ` +
                "Somente leitura";

            if (!ufdbConfigPanel.hidden) {
                renderUfdbConfig(data.content);
            }

            ufdbConfigStatus.textContent =
                "Arquivo carregado com sucesso.";

        } catch (error) {
            console.error(
                "Erro ao carregar ufdbGuard.conf:",
                error
            );

            ufdbConfigOriginal = null;
            ufdbConfigOriginalSha256 = null;
            ufdbConfigDraftContent = null;

            ufdbConfigCode.replaceChildren();

            ufdbConfigStatus.textContent =
                "Não foi possível carregar o ufdbGuard.conf.";
        }
    })();

    ufdbConfigPending = task;

    try {
        await task;
    } finally {
        ufdbConfigPending = null;
        updateUfdbDraftControls();
    }
}


// ============================================================
// ABRIR E FECHAR VISUALIZACAO
// ============================================================

ufdbConfigToggle.addEventListener("click", () => {
    if (ufdbConfigPending || ufdbConfigOperationPending) {
        return;
    }

    const opening = ufdbConfigPanel.hidden;

    ufdbConfigPanel.hidden = !opening;

    ufdbConfigToggle.setAttribute(
        "aria-expanded",
        String(opening)
    );

    ufdbConfigToggle.textContent = opening
        ? "Ocultar configuração"
        : "Visualizar configuração";

    if (opening) {
        if (ufdbConfigDraftContent !== null) {
            renderUfdbConfig(ufdbConfigDraftContent);

            ufdbConfigMeta.textContent =
                "Rascunho local • Ainda não gravado";

            ufdbConfigStatus.textContent =
                "Rascunho preservado no navegador.";

            updateUfdbDraftControls();
        } else {
            void loadUfdbConfig();
        }
    } else {
        ufdbConfigCode.replaceChildren();
    }
});



// ============================================================
// UFDBGUARD - EDITOR LOCAL
// ============================================================

const ufdbConfigEdit =
    document.getElementById("ufdb-config-edit");

const ufdbConfigReadonly =
    document.getElementById("ufdb-config-readonly");

const ufdbConfigEditPanel =
    document.getElementById("ufdb-config-edit-panel");

const ufdbConfigTextarea =
    document.getElementById("ufdb-config-textarea");

const ufdbConfigCancel =
    document.getElementById("ufdb-config-cancel");

const ufdbConfigDraftSave =
    document.getElementById("ufdb-config-draft-save");

const ufdbConfigDraftInfo =
    document.getElementById("ufdb-config-draft-info");


let ufdbConfigEditing = false;
let ufdbConfigDraftContent = null;

const ufdbConfigApply =
    document.getElementById("ufdb-config-apply");

let ufdbConfigOperationPending = false;
let ufdbConfigPendingApplySha256 = null;


// ============================================================
// ESTADO DO BOTAO DE APLICACAO
// ============================================================

function updateUfdbApplyControls() {
    const staged =
        ufdbConfigDraftContent !== null &&
        ufdbConfigOriginalSha256 !== null;

    const retryReload =
        !staged &&
        ufdbConfigOriginalSha256 !== null;

    ufdbConfigApply.style.display =
        staged || retryReload ? "" : "none";

    ufdbConfigApply.disabled =
        ufdbConfigOperationPending ||
        ufdbConfigPending !== null ||
        ufdbConfigEditing ||
        !(staged || retryReload);

    ufdbConfigApply.textContent = staged
        ? "Gravar e recarregar ufdbGuard"
        : "Aplicar arquivo atual";

    ufdbConfigApply.title = staged
        ? "Validar, gravar e recarregar o ufdbGuard"
        : "Aplicar somente a configuração gravada no disco";

    document.getElementById("ufdb-config-rollback").disabled =
        configRollbackBusy || ufdbConfigOperationPending || ufdbConfigPending !== null ||
        ufdbConfigEditing || ufdbConfigOriginalSha256 === null || staged;
}


// ============================================================
// CONTROLES
// ============================================================

function updateUfdbDraftControls() {
    const base =
        ufdbConfigDraftContent ?? ufdbConfigOriginal;

    const changed =
        ufdbConfigEditing &&
        base !== null &&
        ufdbConfigTextarea.value !== base;

    ufdbConfigEdit.disabled =
        ufdbConfigPending !== null ||
        ufdbConfigOperationPending ||
        ufdbConfigEditing ||
        ufdbConfigOriginal === null ||
        ufdbConfigOriginalSha256 === null;

    ufdbConfigEdit.hidden = ufdbConfigEditing;

    ufdbConfigToggle.disabled =
        ufdbConfigPending !== null ||
        ufdbConfigOperationPending ||
        ufdbConfigEditing;

    ufdbConfigDraftSave.disabled =
        !changed || ufdbConfigOperationPending;

    if (ufdbConfigEditing) {
        const content = ufdbConfigTextarea.value;

        const lines =
            content.split("\n").length -
            (content.endsWith("\n") ? 1 : 0);

        ufdbConfigDraftInfo.textContent =
            `${lines} linhas • ` +
            (changed
                ? "Alterações no editor"
                : "Sem novas alterações") +
            " • Somente no navegador";
    }

    updateUfdbApplyControls();
}


// ============================================================
// ENTRAR NO MODO DE EDICAO
// ============================================================

ufdbConfigEdit.addEventListener("click", () => {
    if (
        ufdbConfigPending ||
        ufdbConfigEditing ||
        ufdbConfigOriginal === null ||
        ufdbConfigPanel.hidden
    ) {
        return;
    }

    ufdbConfigEditing = true;

    ufdbConfigTextarea.value =
        ufdbConfigDraftContent ?? ufdbConfigOriginal;

    ufdbConfigReadonly.hidden = true;
    ufdbConfigEditPanel.hidden = false;

    ufdbConfigStatus.textContent =
        "Editando rascunho local. Nenhuma alteração " +
        "foi enviada ao servidor.";

    updateUfdbDraftControls();
    ufdbConfigTextarea.focus();
});


// ============================================================
// ALTERACOES NO EDITOR
// ============================================================

ufdbConfigTextarea.addEventListener(
    "input",
    updateUfdbDraftControls
);

ufdbConfigTextarea.addEventListener(
    "keydown",
    (event) => {
        if (event.key !== "Tab" || event.shiftKey) {
            return;
        }

        event.preventDefault();

        ufdbConfigTextarea.setRangeText(
            "    ",
            ufdbConfigTextarea.selectionStart,
            ufdbConfigTextarea.selectionEnd,
            "end"
        );

        updateUfdbDraftControls();
    }
);


// ============================================================
// ENCERRAR EDICAO
// ============================================================

function exitUfdbEditMode() {
    ufdbConfigEditing = false;

    ufdbConfigEditPanel.hidden = true;
    ufdbConfigReadonly.hidden = false;

    ufdbConfigTextarea.value = "";

    updateUfdbDraftControls();
}


// ============================================================
// ATUALIZAR RASCUNHO
// ============================================================

ufdbConfigDraftSave.addEventListener("click", () => {
    if (
        !ufdbConfigEditing ||
        ufdbConfigDraftSave.disabled
    ) {
        return;
    }

    const content = ufdbConfigTextarea.value;

    ufdbConfigDraftContent =
        content === ufdbConfigOriginal
            ? null
            : content;

    renderUfdbConfig(content);
    exitUfdbEditMode();

    if (ufdbConfigDraftContent !== null) {
        ufdbConfigMeta.textContent =
            "Rascunho local • Ainda não gravado";

        ufdbConfigStatus.textContent =
            "Rascunho atualizado. O arquivo de produção " +
            "não foi modificado.";
    } else {
        ufdbConfigStatus.textContent =
            "Rascunho igual ao arquivo original.";
    }
});


// ============================================================
// CANCELAR EDICAO
// ============================================================

ufdbConfigCancel.addEventListener("click", () => {
    if (!ufdbConfigEditing) {
        return;
    }

    exitUfdbEditMode();

    renderUfdbConfig(
        ufdbConfigDraftContent ?? ufdbConfigOriginal
    );

    ufdbConfigStatus.textContent =
        "Edição cancelada. Nenhuma alteração foi gravada.";
});


// ============================================================
// ALERTAR SOBRE RASCUNHO PENDENTE
// ============================================================

window.addEventListener("beforeunload", (event) => {
    const base =
        ufdbConfigDraftContent ?? ufdbConfigOriginal;

    const editingChanges =
        ufdbConfigEditing &&
        base !== null &&
        ufdbConfigTextarea.value !== base;

    if (
        !editingChanges &&
        ufdbConfigDraftContent === null &&
        ufdbConfigPendingApplySha256 === null &&
        !ufdbConfigOperationPending
    ) {
        return;
    }

    event.preventDefault();
    event.returnValue = "";
});



// ============================================================
// UFDBGUARD - COMUNICACAO ADMINISTRATIVA
// ============================================================

async function postUfdbConfigAdmin(endpoint, payload) {
    const controller = new AbortController();

    const timeout = setTimeout(
        () => controller.abort(),
        90000
    );

    let response;
    let result;

    try {
        response = await fetch(endpoint, {
            method: "POST",
            credentials: "same-origin",
            cache: "no-store",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(payload),
            signal: controller.signal
        });

        result = await response.json();

    } catch (error) {
        throw new Error(
            "Comunicação ou resposta do servidor não confirmada. " +
            "Verifique a configuração e o serviço antes de repetir."
        );

    } finally {
        clearTimeout(timeout);
    }

    if (!result || typeof result !== "object") {
        throw new Error(
            "Resposta administrativa inválida."
        );
    }

    assertAdminReply(response.status, result);

    if (!response.ok || result.ok !== true) {
        const message =
            result.validation?.errors?.[0] ||
            result.detail ||
            result.error ||
            "Operação administrativa rejeitada.";

        const error = new Error(message);
        error.httpStatus = response.status;
        error.result = result;

        throw error;
    }

    return result;
}


// ============================================================
// UFDBGUARD - GRAVAR E RECARREGAR
// ============================================================

ufdbConfigApply.addEventListener("click", async () => {
    const staged =
        ufdbConfigDraftContent !== null &&
        ufdbConfigOriginalSha256 !== null;

    const retryReload =
        !staged &&
        ufdbConfigOriginalSha256 !== null;

    if (
        ufdbConfigOperationPending ||
        ufdbConfigPending ||
        ufdbConfigEditing ||
        !(staged || retryReload)
    ) {
        return;
    }

    const confirmed = window.confirm(
        staged
            ? "Gravar a configuração em " +
              "/usr/local/ufdbguard/etc/ufdbGuard.conf " +
              "e recarregar o ufdbGuard? " +
              "A configuração será validada antes da gravação. " +
              "A versão anterior será preservada se houver alteração."
            : "Aplicar a configuração atual do disco ao ufdbGuard?"
    );

    if (!confirmed) {
        return;
    }

    ufdbConfigOperationPending = true;
    updateUfdbDraftControls();

    let diskSaved = false;

    try {
        if (staged) {
            const content = ufdbConfigDraftContent;

            ufdbConfigStatus.textContent =
                "Validando e gravando ufdbGuard.conf...";

            const result = await postUfdbConfigAdmin(
                "/api/ufdbguard/config/save",
                {
                    content,
                    expected_sha256: ufdbConfigOriginalSha256
                }
            );

            if (
                typeof result.sha256 !== "string" ||
                !/^[a-f0-9]{64}$/.test(result.sha256) ||
                (
                    result.saved !== true &&
                    result.unchanged !== true
                )
            ) {
                throw new Error(
                    "Gravação não confirmada. " +
                    "Verifique o arquivo no servidor."
                );
            }

            diskSaved = true;

            ufdbConfigOriginal = content;
            ufdbConfigOriginalSha256 = result.sha256;
            ufdbConfigPendingApplySha256 = result.sha256;
            ufdbConfigDraftContent = null;

            renderUfdbConfig(content);

            const lines =
                content.split("\n").length -
                (content.endsWith("\n") ? 1 : 0);

            const bytes =
                new TextEncoder().encode(content).length;

            ufdbConfigMeta.textContent =
                `${lines} linhas • ` +
                `${bytes.toLocaleString("pt-BR")} bytes • ` +
                "Somente leitura";
        }

        ufdbConfigPendingApplySha256 = ufdbConfigOriginalSha256;
        ufdbConfigStatus.textContent =
            "Configuração gravada. Solicitando reload do ufdbGuard...";

        const applied = await postUfdbConfigAdmin(
            "/api/ufdbguard/config/apply",
            {
                expected_sha256: ufdbConfigPendingApplySha256
            }
        );

        if (applied.applied !== true) {
            throw new Error(
                "O reload do ufdbGuard não foi confirmado."
            );
        }

        ufdbConfigPendingApplySha256 = null;

        ufdbConfigStatus.textContent =
            "Configuração gravada e comando de reload " +
            "concluído com sucesso. ufdbGuard ativo.";

    } catch (error) {
        console.error(
            "Erro ao gravar/recarregar ufdbGuard:",
            error
        );

        if (isConfirmedAdminBusy(error.httpStatus, error.result)) {
            ufdbConfigStatus.textContent = diskSaved || retryReload
                ? "Bloqueio administrativo ocupado. Reload não iniciado nesta solicitação. Verifique o estado antes de tentar novamente."
                : "Bloqueio administrativo ocupado. Gravação não iniciada. Rascunho preservado; confira a versão antes de repetir.";
        } else if (diskSaved || retryReload) {
            ufdbConfigStatus.textContent =
                "O arquivo foi gravado, mas o reload não foi " +
                `confirmado: ${error.message} ` +
                "Verifique o serviço antes de repetir.";

        } else if (error.httpStatus === 409) {
            ufdbConfigStatus.textContent =
                "Conflito: o ufdbGuard.conf foi alterado no " +
                "servidor. Rascunho preservado. " +
                "Revise antes de tentar novamente.";

        } else if (
            error.httpStatus === 422 ||
            error.result?.policy_denied === true
        ) {
            ufdbConfigStatus.textContent =
                `Configuração rejeitada: ${error.message} ` +
                "Rascunho preservado.";

        } else if (error.httpStatus === 401) {
            ufdbConfigStatus.textContent =
                "Sessão expirada. Faça login novamente. " +
                "Rascunho local preservado.";

        } else {
            ufdbConfigStatus.textContent =
                `Não foi possível confirmar a gravação: ${error.message} ` +
                "Rascunho local preservado.";
        }

    } finally {
        ufdbConfigOperationPending = false;
        updateUfdbDraftControls();
    }
});

updateUfdbDraftControls();


// Single-level rollback. The server, not this UI, authorizes the operation.
function rollbackDialog(message, available) {
    const dialog = document.getElementById("config-rollback-dialog");
    document.getElementById("config-rollback-message").textContent = message;
    document.getElementById("config-rollback-confirm").disabled = !available;
    dialog.returnValue = "cancel";
    return new Promise((resolve, reject) => {
        const closed = () => resolve(available && dialog.returnValue === "restore");
        dialog.addEventListener("close", closed, {once: true});
        try {
            dialog.showModal();
        } catch (error) {
            dialog.removeEventListener("close", closed);
            reject(error);
        }
    });
}

async function runConfigRollback(service) {
    const squid = service === "squid";
    const button = document.getElementById(`${squid ? "squid" : "ufdb"}-config-rollback`);
    if (configRollbackBusy || button.disabled) return;
    const panel = squid ? squidConfigPanel : ufdbConfigPanel;
    if (panel.hidden) return;
    const currentHash = squid ? squidConfigOriginalSha256 : ufdbConfigOriginalSha256;
    if (!/^[a-f0-9]{64}$/.test(currentHash || "")) return;
    const status = squid ? squidConfigStatus : ufdbConfigStatus;
    const post = squid ? postSquidAdmin : postUfdbConfigAdmin;
    const load = squid ? loadSquidConfig : loadUfdbConfig;
    const label = squid ? "squid.conf" : "ufdbGuard.conf";
    const url = `/api/${service}/config/rollback`;
    const sync = () => { updateSquidControlState(); updateUfdbDraftControls(); };
    configRollbackBusy = true;
    if (squid) squidConfigOperationPending = true;
    else ufdbConfigOperationPending = true;
    sync();
    let submitted = false;
    try {
        status.textContent = "Consultando backup anterior...";
        const state = await post(`${url}/status`, {});
        if (state.sha256 !== currentHash) {
            await load();
            status.textContent = "O arquivo mudou no servidor. Revise a configuração e tente novamente.";
            return;
        }
        if (state.available !== true) {
            await rollbackDialog(`Nenhum backup anterior disponível para ${label}.`, false);
            status.textContent = "Nenhum backup disponível para a configuração atual.";
            return;
        }
        if (!/^[a-f0-9]{64}$/.test(state.previous_sha256 || "")) {
            throw new Error("Hash do backup inválido.");
        }
        if (!await rollbackDialog(`Restaurar a versão anterior de ${label}? SHA-256 do backup: ${state.previous_sha256.slice(0, 12)}…`, true)) {
            status.textContent = "Restauração cancelada. Nenhuma alteração solicitada.";
            return;
        }
        submitted = true;
        status.textContent = "Validando e restaurando o arquivo anterior...";
        const result = await post(url, {
            expected_sha256: currentHash,
            previous_sha256: state.previous_sha256,
            confirm: true
        });
        if (result.restored !== true || result.saved !== true || result.applied !== false || result.sha256 !== state.previous_sha256) {
            throw new Error("Resposta de restauração inconclusiva.");
        }
        await load();
        const loaded = squid ? squidConfigOriginalSha256 : ufdbConfigOriginalSha256;
        if (loaded !== result.sha256) {
            throw new Error("Restauração respondida, mas a leitura do arquivo não foi confirmada.");
        }
        if (squid) squidConfigPendingApplySha256 = loaded;
        else ufdbConfigPendingApplySha256 = loaded;
        status.textContent = "Arquivo anterior restaurado. Nenhum reload solicitado. Revise o conteúdo e clique em Aplicar arquivo atual.";
    } catch (error) {
        if (isConfirmedAdminBusy(error.httpStatus, error.result)) {
            status.textContent = "Bloqueio administrativo ocupado. " +
                (submitted ? "Restauração não iniciada." : "Consulta não iniciada.") +
                " Confira o estado antes de repetir.";
        } else if (submitted) {
            // An HTTP failure can occur after the disk commit. Never retry automatically.
            await load();
            status.textContent = `Restauração não confirmada: ${error.message} Confira o arquivo e o serviço antes de repetir.`;
        } else {
            status.textContent = `Não foi possível consultar o rollback: ${error.message}`;
        }
    } finally {
        if (squid) squidConfigOperationPending = false;
        else ufdbConfigOperationPending = false;
        configRollbackBusy = false;
        sync();
    }
}

document.getElementById("squid-config-rollback").addEventListener("click", () => void runConfigRollback("squid"));
document.getElementById("ufdb-config-rollback").addEventListener("click", () => void runConfigRollback("ufdbguard"));
