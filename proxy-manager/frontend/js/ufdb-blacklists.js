/*
 * proxy manager
 * Gerenciamento de Blacklists ufdbGuard
 * Etapa inicial: listagem, pesquisa e leitura.
 */

(() => {
    "use strict";

    const listElement =
        document.getElementById("ufdb-blacklists-items");

    if (!listElement) {
        return;
    }

    const statusElement =
        document.getElementById("ufdb-blacklists-status");

    const searchElement =
        document.getElementById("ufdb-blacklists-search");


    const detailPanel =
        document.getElementById("ufdb-blacklist-detail");

    const detailTitle =
        document.getElementById("ufdb-blacklist-detail-title");

    const detailMeta =
        document.getElementById("ufdb-blacklist-detail-meta");

    const detailCode =
        document.getElementById("ufdb-blacklist-detail-code");

    const closeButton =
        document.getElementById("ufdb-blacklist-close");

    let blacklists = [];
    let loading = false;
    let detailRequestId = 0;
    let expandedButton = null;

    const editButton =
        document.getElementById("ufdb-blacklist-edit");

    const readonlyPanel =
        document.getElementById("ufdb-blacklist-readonly");

    const editPanel =
        document.getElementById("ufdb-blacklist-edit-panel");

    const editorTextarea =
        document.getElementById("ufdb-blacklist-textarea");

    const cancelEditButton =
        document.getElementById("ufdb-blacklist-cancel");

    const draftSaveButton =
        document.getElementById("ufdb-blacklist-draft-save");

    const draftInfo =
        document.getElementById("ufdb-blacklist-draft-info");

    const blacklistDrafts = new Map();

    let currentDetail = null;
    let editorActive = false;
    let publishing = false;

    const pendingKey = "proxy-blacklist-pending-publication";

    const publishButton = draftSaveButton;
    publishButton.textContent = "Atualizar";
    publishButton.disabled = true;

    const editorLabel = editPanel.querySelector(
        'label[for="ufdb-blacklist-textarea"]'
    );

    if (editorLabel) {
        editorLabel.textContent = "Editar domínios";
    }

    const editorNote = Array.from(
        editPanel.querySelectorAll("*")
    ).reverse().find(element =>
        element.textContent.trim().startsWith(
            "O rascunho fica somente no navegador."
        )
    );

    if (editorNote) {
        editorNote.textContent =
            "As alterações serão aplicadas após a confirmação.";
    }

    const publicationNotice = document.createElement("p");
    publicationNotice.className = "ufdb-muted";
    publicationNotice.setAttribute("role", "status");
    publicationNotice.setAttribute("aria-live", "polite");
    publicationNotice.style.overflowWrap = "anywhere";
    publicationNotice.hidden = true;

    statusElement.after(publicationNotice);

    function showPublicationNotice(message) {
        publicationNotice.textContent = message;
        publicationNotice.hidden = false;
    }

    function pendingPublication() {
        try {
            return localStorage.getItem(pendingKey);
        } catch {
            return "storage-unavailable";
        }
    }

    if (pendingPublication()) {
        showPublicationNotice(
            "Existe uma publicação não confirmada ou " +
            "o armazenamento local está indisponível. " +
            "Verifique o estado do servidor antes de gravar."
        );
    }

    window.addEventListener("storage", event => {
        if (event.key !== pendingKey) return;

        if (pendingPublication()) {
            showPublicationNotice(
                "Existe uma publicação pendente. " +
                "Novas gravações estão bloqueadas."
            );
        }

        updateEditorInfo();
    });

    detailTitle.style.display = "none";
    editButton.hidden = false;
    editButton.remove();


    // ========================================================
    // REQUISICOES AUTENTICADAS
    // ========================================================

    async function fetchBlacklistJSON(url) {
        const response = await fetch(url, {
            credentials: "same-origin",
            cache: "no-store",
            signal: AbortSignal.timeout(15000)
        });

        if (response.status === 401) {
            throw new Error(
                "Sessão expirada. Faça login novamente."
            );
        }

        if (!response.ok) {
            throw new Error(
                `Falha na API: HTTP ${response.status}.`
            );
        }

        const data = await response.json();

        if (!data || data.ok !== true) {
            throw new Error(
                "Resposta inesperada da API."
            );
        }

        return data;
    }


    // ========================================================
    // ESTADO DA COMPILACAO
    // ========================================================

    function compilationLabel(status) {
        switch (status) {
            case "apparently_current":
                return "Tabela aparentemente atualizada";

            case "outdated":
                return "Compilação pendente";

            case "missing":
                return "Tabela não encontrada";

            case "error":
                return "Erro de leitura";

            default:
                return "Situação desconhecida";
        }
    }


    // ========================================================
    // CRIACAO SEGURA DE ELEMENTOS
    // ========================================================

    function createTextElement(tag, className, value) {
        const element = document.createElement(tag);

        if (className) {
            element.className = className;
        }

        element.textContent = value;

        return element;
    }


    // ========================================================
    // FECHAR VISUALIZACAO
    // ========================================================


    // ========================================================
    // RASCUNHOS LOCAIS
    // ========================================================

    function getCurrentDraft() {
        if (!currentDetail) {
            return null;
        }

        const draft = blacklistDrafts.get(
            currentDetail.name
        );

        if (
            !draft ||
            draft.sha256 !== currentDetail.sha256
        ) {
            return null;
        }

        return draft;
    }


    function previewContent() {
        if (!currentDetail) {
            return "";
        }

        return getCurrentDraft()?.content ??
            currentDetail.original;
    }


    function updateEditorInfo() {
        if (!currentDetail || !editorActive) {
            draftSaveButton.disabled = true;
            publishButton.disabled = true;
            return;
        }

        const changed =
            editorTextarea.value !== currentDetail.original;



        publishButton.disabled =
            publishing ||
            Boolean(pendingPublication()) ||
            Boolean(currentDetail.conflict) ||
            editorTextarea.value === currentDetail.original;

        const lines = editorTextarea.value
            .split("\n").length -
            (editorTextarea.value.endsWith("\n") ? 1 : 0);

        draftInfo.textContent =
            `${lines} linhas • ` +
            (publishing
                ? "Atualizando blacklist..."
                : changed
                    ? "Alterações pendentes"
                    : "Sem alterações");
    }


    function showPreview() {
        if (!currentDetail) {
            return;
        }

        const content = previewContent();
        const draft = getCurrentDraft();

        const count = content.split(/\r?\n/).filter(
            line =>
                line.trim() &&
                !line.trimStart().startsWith("#")
        ).length;

        const bytes = new TextEncoder()
            .encode(content).length;

        const staleDraft =
            blacklistDrafts.has(currentDetail.name) &&
            !draft;

        detailMeta.textContent =
            (draft ? `${count} domínios • ` : "") +
            `${bytes.toLocaleString("pt-BR")} bytes • ` +
            (
                draft
                    ? "Rascunho local — ainda não gravado"
                    : staleDraft
                        ? "Arquivo alterado no servidor; " +
                          "rascunho anterior requer revisão"
                        : "Somente leitura"
            );

        renderDomains(content);
    }


    function stopEditing() {
        editorActive = false;

        editPanel.hidden = true;
        readonlyPanel.hidden = false;

        editorTextarea.value = "";

        editButton.disabled =
            !currentDetail ||
            loading;
        searchElement.disabled = loading;

        draftSaveButton.disabled = true;
    }


    function closeDetail() {
        if (publishing) return false;

        if (
            editorActive &&
            currentDetail &&
            editorTextarea.value !== previewContent() &&
            !window.confirm(
                "Descartar alterações ainda não gravadas?"
            )
        ) {
            return false;
        }

        stopEditing();
        currentDetail = null;
        editButton.disabled = true;

        detailRequestId++;

        detailPanel.hidden = true;
        detailCode.replaceChildren();

        detailTitle.textContent = "";
        detailMeta.textContent = "";

        if (expandedButton) {
            editButton.replaceWith(expandedButton);
            expandedButton.setAttribute(
                "aria-expanded",
                "false"
            );
            expandedButton = null;
        }

        return true;
    }


    // ========================================================
    // VISUALIZAR ARQUIVO DOMAINS
    // ========================================================

    function renderDomains(content) {
        const fragment = document.createDocumentFragment();
        const lines = content.split("\n");

        if (
            lines.length > 1 &&
            lines[lines.length - 1] === ""
        ) {
            lines.pop();
        }

        lines.forEach((value, index) => {
            const row = createTextElement(
                "div",
                "config-code-line",
                ""
            );

            const number = createTextElement(
                "span",
                "config-line-number",
                String(index + 1)
            );

            number.setAttribute("aria-hidden", "true");

            const text = createTextElement(
                "span",
                "config-line-text",
                value || " "
            );

            row.append(number, text);
            fragment.append(row);
        });

        detailCode.replaceChildren(fragment);
    }


    async function openBlacklist(name, row, button) {
        if (
            expandedButton === button &&
            !detailPanel.hidden
        ) {
            closeDetail();
            return;
        }

        // Preserva a edicao quando o usuario cancela o fechamento.
        if (!closeDetail()) {
            return;
        }

        const requestId = ++detailRequestId;

        expandedButton = button;
        button.replaceWith(editButton);
        editButton.disabled = true;
        button.setAttribute(
            "aria-expanded",
            "true"
        );

        // Move o painel existente para dentro da linha.
        // Nao cria um segundo painel.
        row.appendChild(detailPanel);

        detailPanel.hidden = false;

        detailTitle.textContent = name;
        detailMeta.textContent =
            "Carregando arquivo domains...";

        detailCode.replaceChildren();

        try {
            const data = await fetchBlacklistJSON(
                "/api/ufdbguard/blacklists/" +
                encodeURIComponent(name)
            );

            if (requestId !== detailRequestId) {
                return;
            }

            if (
                data.name !== name ||
                typeof data.content !== "string" ||
                data.readonly !== true ||
                typeof data.configured !== "boolean" ||
                !Number.isInteger(data.domains_count) ||
                typeof data.sha256 !== "string" ||
                !/^[a-f0-9]{64}$/.test(data.sha256)
            ) {
                throw new Error(
                    "Dados inválidos retornados pela API."
                );
            }

            detailMeta.textContent =
                `${data.domains_count} domínios • ` +
                `${data.size_bytes.toLocaleString("pt-BR")} bytes • ` +
                "Somente leitura";

            currentDetail = {
                name: data.name,
                original: data.content,
                configured: data.configured,
                sha256: data.sha256
            };

            editButton.disabled = false;
            showPreview();

        } catch (error) {
            if (requestId !== detailRequestId) {
                return;
            }

            console.error(
                "Erro ao consultar blacklist:",
                error
            );

            detailMeta.textContent = error.message;
        }
    }


    // ========================================================
    // LISTAGEM DE CATEGORIAS
    // ========================================================

    function renderBlacklists() {
        if (!closeDetail()) return;

        const filter =
            searchElement.value.trim().toLowerCase();

        const filtered = blacklists.filter(item =>
            item.name.toLowerCase().includes(filter)
        );

        const fragment = document.createDocumentFragment();

        for (const item of filtered) {
            const row = document.createElement("div");
            row.className = "ufdb-blacklist-item";

            const info = document.createElement("div");
            info.className = "ufdb-blacklist-info";

            const title = createTextElement(
                "strong",
                "ufdb-blacklist-name",
                item.name
            );

            const domains =
                Number.isInteger(item.domains_count)
                    ? `${item.domains_count} domínios`
                    : "Domínios indisponíveis";

            const meta = createTextElement(
                "span",
                "ufdb-blacklist-meta",
                domains + " • " +
                (item.missing_files === true && item.configured === true
                    ? "Arquivos ausentes — regularize o ufdbGuard.conf antes do reload"
                    : item.configured === false
                        ? "Não configurada no ufdbGuard"
                        : compilationLabel(item.compilation_status))
            );

            if (item.configured === true && item.missing_files === true) {
                meta.style.color = "#b45309";
            }
            info.append(title, meta);

            const actions = document.createElement("div");
            actions.className = "ufdb-blacklist-actions";

            const viewButton = document.createElement("button");
            viewButton.type = "button";
            viewButton.className = "config-button";
            viewButton.textContent = "Visualizar";
            viewButton.dataset.blacklistName = item.name;

            viewButton.setAttribute(
                "aria-controls",
                "ufdb-blacklist-detail"
            );

            viewButton.setAttribute(
                "aria-expanded",
                "false"
            );

            viewButton.disabled =
                item.compilation_status === "error";

            viewButton.addEventListener("click", () => {
                if (loading) return;
                void openBlacklist(
                    item.name,
                    row,
                    viewButton
                );
            });

            const deleteButton = document.createElement("button");
            deleteButton.type = "button";
            deleteButton.className =
                "config-button config-button-secondary";

            deleteButton.textContent = "Excluir";
            deleteButton.disabled = item.configured !== false || Boolean(pendingPublication());
            deleteButton.title = item.configured !== false
                ? "Exclusão indisponível: categoria configurada ou estado não confirmado."
                : "Excluir blacklist local com backup administrativo.";
            deleteButton.style.color = "#dc2626";
            deleteButton.dataset.blacklistDelete = item.name;
            deleteButton.dataset.blacklistConfigured = String(item.configured);
            deleteButton.addEventListener("click", () => {
                void deleteBlacklist(item, deleteButton);
            });
            actions.append(viewButton);
            if (item.compilation_status !== "error" && item.missing_files !== true) {
                actions.append(deleteButton);
            }
            row.append(info, actions);

            fragment.append(row);
        }

        if (filtered.length === 0) {
            fragment.append(
                createTextElement(
                    "p",
                    "ufdb-muted",
                    "Nenhuma blacklist encontrada."
                )
            );
        }

        listElement.replaceChildren(fragment);
    }


    // ========================================================
    // CARREGAR LISTA DA API
    // ========================================================

    // Notificacao de exclusao visivel em qualquer ponto da listagem.
    let deleteToast = null;
    let deleteToastMessage = null;

    function showDeleteNotice(message) {
        showPublicationNotice(message);

        if (!deleteToast) {
            deleteToast = document.createElement("div");
            deleteToast.id = "ufdb-delete-toast";
            Object.assign(deleteToast.style, {
                position: "fixed", right: "16px", bottom: "16px",
                zIndex: "10000", width: "380px",
                maxWidth: "calc(100vw - 32px)",
                boxSizing: "border-box", padding: "16px",
                background: "#ffffff", color: "#1e293b",
                border: "1px solid #cbd5e1", borderRadius: "10px",
                boxShadow: "0 6px 24px rgba(0,0,0,.18)",
                overflowWrap: "anywhere", fontSize: "14px"
            });
            const heading = document.createElement("div");
            heading.style.display = "flex";
            heading.style.justifyContent = "space-between";
            heading.style.alignItems = "center";
            const title = document.createElement("strong");
            title.textContent = "Exclusão de blacklist";
            const dismiss = document.createElement("button");
            dismiss.type = "button";
            dismiss.className = "config-button config-button-secondary";
            dismiss.textContent = "Fechar";
            dismiss.addEventListener("click", () => {
                deleteToast.hidden = true;
            });
            heading.append(title, dismiss);
            deleteToastMessage = document.createElement("p");
            deleteToastMessage.style.margin = "12px 0 0";
            // A mensagem original continua sendo anunciada pelo aria-live.
            deleteToastMessage.setAttribute("aria-hidden", "true");
            deleteToast.append(heading, deleteToastMessage);
            document.body.appendChild(deleteToast);
        }

        deleteToastMessage.textContent = message;
        deleteToast.hidden = false;
    }

    async function deleteBlacklist(item, button) {
        if (loading || publishing || editorActive || createDialog.open ||
            button.disabled || item.compilation_status === "error" ||
            item.missing_files === true || item.configured !== false) return;
        const configured = item.configured;
        if (pendingPublication() || blacklistDrafts.has(item.name)) {
            showDeleteNotice("Existe operação ou rascunho pendente. Resolva antes de excluir.");
            return;
        }
        const name = item.name;
        if (!/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(name) || !closeDetail()) return;
        const url = "/api/ufdbguard/blacklists/" + encodeURIComponent(name);
        const validHash = v => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
        let marker = null, sent = false, completed = false, backupId = null;
        function releaseMarker() {
            if (marker !== null && localStorage.getItem(pendingKey) === marker) {
                localStorage.removeItem(pendingKey);
            }
        }
        publishing = true;
        button.disabled = true;
        button.textContent = "Verificando...";
        searchElement.disabled = true;
        try {
            const detail = await fetchBlacklistJSON(url);
            if (detail.name !== name || detail.configured !== configured ||
                detail.readonly !== true || !validHash(detail.sha256) ||
                detail.sha256 !== item.sha256 ||
                !Object.hasOwn(detail, "compiled_sha256") ||
                !(detail.compiled_sha256 === null || validHash(detail.compiled_sha256)) ||
                !Number.isSafeInteger(detail.domains_count) || detail.domains_count < 0) {
                throw new Error("Categoria ou hashes divergentes. Atualize a lista.");
            }
            const warning = configured
                ? "\n\nATENÇÃO: esta blacklist está configurada no ufdbGuard. " +
                  "A exclusão remove apenas os arquivos. A configuração e as ACLs permanecerão inalteradas. " +
                  "A filtragem pode ser afetada. Regularize as referências ANTES de qualquer reload ou restart do ufdbGuard."
                : "";
            if (!window.confirm(`Excluir a blacklist ${configured ? "configurada" : "local"} ${name}?\n\n` +
                `Domínios: ${detail.domains_count}\n` +
                "Um backup administrativo será preservado. Sem reload do ufdbGuard." + warning)) {
                showDeleteNotice("Exclusão cancelada.");
                return;
            }
            if (pendingPublication()) throw new Error("Outra operação está pendente.");
            const payload = {
                expected_sha256: detail.sha256,
                expected_compiled_sha256: detail.compiled_sha256,
                confirm: true,
                confirm_configured: configured
            };
            marker = JSON.stringify({operation: "delete", category: name,
                ...payload, started_at: new Date().toISOString()});
            localStorage.setItem(pendingKey, marker);
            if (localStorage.getItem(pendingKey) !== marker) {
                throw new Error("Marcador local não confirmado.");
            }
            button.textContent = "Excluindo...";
            showDeleteNotice(`Excluindo ${name}. Não repita a operação.`);
            sent = true;
            const response = await fetch(url + "/delete", {
                method: "POST", credentials: "same-origin", cache: "no-store",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify(payload), signal: AbortSignal.timeout(150000)
            });
            const data = await response.json();
            const message = data?.error || data?.detail || "Resposta não confirmada.";
            assertAdminReply(response.status, data);
            if (isConfirmedAdminBusy(response.status, data)) {
                releaseMarker();
                showDeleteNotice("Bloqueio administrativo ocupado. Exclusão não iniciada. Atualize a consulta antes de repetir.");
            } else if (response.status === 200 && data?.ok === true && data.deleted === true &&
                data.category === name && data.configured === configured && data.applied === false &&
                data.configuration_cleanup_required === configured &&
                data.reload_executed === false && data.reload_required === false &&
                data.backup_created === true && data.sha256 === payload.expected_sha256 &&
                data.compiled_sha256 === payload.expected_compiled_sha256 &&
                data.status_uncertain === false && data.recovery_required === false &&
                typeof data.backup_id === "string" && /^[a-f0-9]{32}$/.test(data.backup_id) &&
                data.backup_name === "deleted-" + data.backup_id) {
                backupId = data.backup_id;
                completed = true;
            } else if (data?.ok === false && data.deleted === false &&
                data.status_uncertain === false && data.recovery_required !== true &&
                data.reload_executed === false &&
                ([400, 404, 409, 422].includes(response.status) ||
                 (response.status === 503 && data.disabled === true))) {
                releaseMarker();
                showDeleteNotice("Exclusão rejeitada: " + message);
            } else {
                throw new Error(message);
            }
        } catch (error) {
            if (!sent) {
                try { releaseMarker(); } catch { /* preservar bloqueio */ }
            }
            showDeleteNotice((sent ? "Resultado não confirmado: " : "Exclusão não iniciada: ") +
                error.message + (sent ? " Não repita. Verifique o journal e os logs." : ""));
        } finally {
            publishing = false;
            button.textContent = "Excluir";
            searchElement.disabled = editorActive;
            button.disabled = item.configured !== false || Boolean(pendingPublication());
        }
        if (completed) {
            const refreshed = await loadBlacklists();
            const remaining = blacklists.find(entry => entry.name === name);
            const deletionVisible = !remaining || (configured &&
                remaining.configured === true && remaining.missing_files === true &&
                remaining.configuration_cleanup_required === true && remaining.compilation_status === "error");
            if (refreshed && deletionVisible) {
                try {
                    releaseMarker();
                    for (const control of listElement.querySelectorAll("button[data-blacklist-delete]")) {
                        control.disabled = control.dataset.blacklistConfigured !== "false" || Boolean(pendingPublication());
                    }
                    showDeleteNotice(`${name}: exclusão confirmada, sem reload. Backup: ${backupId}.` +
                        (configured ? " Regularize o ufdbGuard.conf antes de qualquer reload ou restart." : ""));
                } catch {
                    showDeleteNotice(`${name}: excluída; marcador local não liberado. Backup: ${backupId}.`);
                }
            } else {
                showDeleteNotice(`${name}: exclusão confirmada, mas lista não confirmada. Backup: ${backupId}. Não repita.`);
            }
        }
    }

    async function loadBlacklists(preferredName = null) {
        if (loading || editorActive || publishing) return false;

        const reopenName = preferredName ?? expandedButton?.dataset.blacklistName;
        let refreshed = false;

        loading = true;
        editButton.disabled = true;
        closeButton.disabled = true;
        searchElement.disabled = true;

        statusElement.textContent =
            "Carregando blacklists...";

        try {
            const data = await fetchBlacklistJSON(
                "/api/ufdbguard/blacklists"
            );

            if (
                !Array.isArray(data.blacklists) ||
                !Number.isInteger(data.total) ||
                data.total !== data.blacklists.length ||
                !data.blacklists.every(item =>
                    item &&
                    typeof item.name === "string" &&
                    typeof item.configured === "boolean" &&
                    typeof item.compilation_status === "string"
                )
            ) {
                throw new Error(
                    "Inventário retornado em formato inválido."
                );
            }

            blacklists = data.blacklists;

            const totalDomains = blacklists.reduce(
                (total, item) =>
                    total + (
                        Number.isInteger(item.domains_count)
                            ? item.domains_count
                            : 0
                    ),
                0
            );

            const errors = blacklists.filter(
                item => item.compilation_status === "error"
            ).length;

            statusElement.textContent =
                `${data.total} blacklists • ` +
                `${totalDomains} domínios` +
                (errors ? ` • ${errors} erro(s) de leitura` : "");

            renderBlacklists();
            refreshed = true;

        } catch (error) {
            console.error(
                "Erro ao carregar blacklists:",
                error
            );

            statusElement.textContent =
                `Falha ao atualizar lista: ${error.message}` +
                (blacklists.length
                    ? " Os dados exibidos podem estar desatualizados."
                    : "");
        } finally {
            loading = false;
            closeButton.disabled = false;
            editButton.disabled =
                !currentDetail ||
                editorActive;
            searchElement.disabled = editorActive;
        }

        // Reabrir a categoria apos atualizar o inventario.
        if (refreshed && reopenName) {
            const button = Array.from(
                listElement.querySelectorAll(
                    "button[data-blacklist-name]"
                )
            ).find(
                item => item.dataset.blacklistName === reopenName
            );

            if (button && !button.disabled) {
                await openBlacklist(
                    reopenName,
                    button.closest(".ufdb-blacklist-item"),
                    button
                );
            }
        }

        return refreshed;
    }


    // ========================================================
    // EVENTOS
    // ========================================================


    // ========================================================
    // EDITAR DOMAINS
    // ========================================================

    editButton.addEventListener("click", () => {
        if (
            !currentDetail ||
            editorActive ||
            loading
        ) {
            return;
        }

        editorActive = true;
        if (editorNote) {
            editorNote.textContent = currentDetail.configured
                ? "As alterações serão aplicadas após a confirmação."
                : "As alterações serão gravadas localmente, sem reload.";
        }

        editorTextarea.value = previewContent();

        readonlyPanel.hidden = true;
        editPanel.hidden = false;

        editButton.disabled = true;

        searchElement.disabled = true;

        updateEditorInfo();
        editorTextarea.focus();
    });


    editorTextarea.addEventListener(
        "input",
        updateEditorInfo
    );


    editorTextarea.addEventListener("keydown", event => {
        if (event.key !== "Tab" || event.shiftKey) {
            return;
        }

        event.preventDefault();

        editorTextarea.setRangeText(
            "    ",
            editorTextarea.selectionStart,
            editorTextarea.selectionEnd,
            "end"
        );

        updateEditorInfo();
    });


    // ========================================================
    // ATUALIZAR RASCUNHO
    // ========================================================



    // ========================================================
    // CANCELAR EDICAO
    // ========================================================

    publishButton.addEventListener("click", async () => {

        if (
            publishing ||
            !currentDetail ||
            !editorActive ||
            publishButton.disabled ||
            pendingPublication()
        ) {
            return;
        }

        const name = currentDetail.name;
        const content = editorTextarea.value;
        const expectedSha = currentDetail.sha256;
        const isLocal = currentDetail.configured === false;

        if (!window.confirm(
            isLocal
                ? `Gravar a blacklist local ${name}?\n\n` +
                  "A tabela será atualizada se necessário, sem reload."
                : `Gravar a blacklist ${name} em produção?\n\n` +
                  "A tabela será recompilada e o ufdbGuard será recarregado."
        )) {
            return;
        }

        if (pendingPublication()) {
            updateEditorInfo();
            return;
        }

        const marker = JSON.stringify({
            category: name,
            expected_sha256: expectedSha,
            started_at: new Date().toISOString()
        });

        try {
            localStorage.setItem(pendingKey, marker);
        } catch {
            showPublicationNotice(
                "Não foi possível registrar a operação. " +
                "Gravação cancelada."
            );
            updateEditorInfo();
            return;
        }

        function releaseMarker() {
            if (localStorage.getItem(pendingKey) === marker) {
                localStorage.removeItem(pendingKey);
            }
        }

        publishing = true;

        let completed = false;

        publishButton.textContent = "Atualizando...";
        editorTextarea.readOnly = true;
        closeButton.disabled = true;
        cancelEditButton.disabled = true;
        searchElement.disabled = true;

        updateEditorInfo();

        showPublicationNotice(
            `Publicando ${name}. Aguarde a confirmação.`
        );

        try {
            const response = await fetch(
                "/api/ufdbguard/blacklists/" +
                encodeURIComponent(name) +
                "/update",
                {
                    method: "POST",
                    credentials: "same-origin",
                    cache: "no-store",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        content,
                        expected_sha256: expectedSha
                    }),
                    signal: AbortSignal.timeout(150000)
                }
            );

            const data = await response.json();

            if (!data || typeof data.ok !== "boolean") {
                throw new Error("Resposta administrativa inválida.");
            }

            const message =
                typeof data.error === "string"
                    ? data.error
                    : typeof data.detail === "string"
                        ? data.detail
                        : "Operação não confirmada.";

            assertAdminReply(response.status, data);

            if (isConfirmedAdminBusy(response.status, data)) {
                releaseMarker();
                showPublicationNotice("Bloqueio administrativo ocupado. Atualização não iniciada. Edição preservada; confira a versão antes de repetir.");
            } else if (
                response.ok &&
                data.ok === true &&
                typeof data.sha256 === "string" &&
                /^[a-f0-9]{64}$/.test(data.sha256) &&
                (isLocal
                    ? data.configured === false &&
                      data.applied === false &&
                      data.reload_executed === false &&
                      ((data.saved === true && data.category === name &&
                        data.reload_required === false &&
                        data.compiled === (content !== "")) ||
                       (data.unchanged === true && data.saved === false &&
                        data.sha256 === expectedSha))
                    : ((data.saved === true && data.applied === true &&
                        data.reload_confirmed === true) ||
                       (data.unchanged === true && data.saved === false &&
                        data.sha256 === expectedSha)))
            ) {
                releaseMarker();

                currentDetail.original = content;
                currentDetail.sha256 = data.sha256;

                blacklistDrafts.delete(name);

                completed = true;

                let notice = data.unchanged === true
                    ? `${name}: nenhuma alteração necessária.`
                    : isLocal
                        ? `${name}: gravação local confirmada, sem reload.`
                        : `${name}: gravação, compilação e reload confirmados.`;

                if (
                    Array.isArray(data.reload_warnings) &&
                    data.reload_warnings.length
                ) {
                    notice +=
                        ` ${data.reload_warnings.length}` +
                        " aviso(s) durante o reload.";
                }

                if (data.compile_output) {
                    notice +=
                        " Avisos do compilador: " +
                        String(data.compile_output);
                }

                showPublicationNotice(notice);

            } else if (
                response.status === 409 &&
                data.ok === false &&
                data.conflict === true
            ) {
                releaseMarker();
                currentDetail.conflict = true;

                showPublicationNotice(
                    "Conflito de versão. Copie suas alterações " +
                    "antes de fechar e atualizar a lista."
                );

            } else if (
                data.ok === false &&
                (
                    [400, 401, 403, 404, 413, 415]
                        .includes(response.status) ||
                    (
                        response.status === 422 &&
                        data.saved === false
                    ) || (
                        response.status === 503 && isLocal &&
                        data.detail === "Atualizacao local desabilitada."
                    )
                )
            ) {
                releaseMarker();

                showPublicationNotice(
                    "Atualização rejeitada: " + message
                );

            } else {
                throw new Error(message);
            }

        } catch (error) {

            // Preservar o marcador local quando o
            // resultado administrativo nao for confirmado.
            showPublicationNotice(
                "Resultado não confirmado: " +
                error.message +
                " Não repita a operação. " +
                "Verifique o journal e os logs do servidor."
            );

        } finally {
            publishing = false;

            publishButton.textContent = "Atualizar";

            editorTextarea.readOnly = false;
            closeButton.disabled = false;
            cancelEditButton.disabled = false;

            updateEditorInfo();
        }

        if (completed) {
            stopEditing();
            showPreview();

            await loadBlacklists();
        }
    });


    cancelEditButton.addEventListener("click", () => {
        if (!editorActive) {
            return;
        }

        stopEditing();
        showPreview();
    });


    // ========================================================
    // ALERTA DE RASCUNHOS PENDENTES
    // ========================================================

    window.addEventListener("beforeunload", event => {
        const unsavedEditor =
            editorActive &&
            currentDetail &&
            editorTextarea.value !== previewContent();

        if (!publishing && !unsavedEditor && blacklistDrafts.size === 0) {
            return;
        }

        event.preventDefault();
        event.returnValue = "";
    });


    searchElement.addEventListener(
        "input",
        renderBlacklists
    );


    closeButton.addEventListener(
        "click",
        closeDetail
    );


    // ========================================================
    // INICIALIZACAO
    // ========================================================



    // ========================================================
    // MODAL - NOVA BLACKLIST
    // ========================================================

    const createTrigger = document.querySelector(
        "[data-ufdb-blacklist-create]"
    );

    const createDialog = document.getElementById(
        "ufdb-blacklist-create-dialog"
    );

    const createForm = document.getElementById(
        "ufdb-blacklist-create-form"
    );

    const createName = document.getElementById(
        "ufdb-create-name"
    );

    const createDomains = document.getElementById(
        "ufdb-create-domains"
    );

    const createStatus = document.getElementById(
        "ufdb-create-status"
    );

    const createCancel = document.getElementById(
        "ufdb-create-cancel"
    );

    const createClose = document.getElementById(
        "ufdb-create-close"
    );

    const createSubmit = document.getElementById("ufdb-create-submit");

    function showCreateStatus(message) {
        createStatus.textContent = message;
        createStatus.hidden = false;
    }

    function openCreateDialog() {
        if (publishing || loading || createDialog.open) return;
        if (pendingPublication()) {
            showPublicationNotice("Existe uma publicação não confirmada. Verifique o servidor antes de gravar.");
            return;
        }
        if (editorActive) {
            showPublicationNotice("Conclua ou cancele a edição atual antes de criar outra blacklist.");
            return;
        }

        createForm.reset();
        createSubmit.disabled = false;
        createStatus.hidden = true;
        createStatus.textContent = "";

        document.body.classList.add(
            "ufdb-create-modal-open"
        );

        createDialog.showModal();
        createName.focus();
    }

    function closeCreateDialog() {
        if (createDialog.open && !publishing) {
            createDialog.close();
        }
    }

    createTrigger.addEventListener(
        "click",
        openCreateDialog
    );

    createCancel.addEventListener(
        "click",
        closeCreateDialog
    );

    createClose.addEventListener(
        "click",
        closeCreateDialog
    );

    createDialog.addEventListener("cancel", event => {
        if (publishing) event.preventDefault();
    });

    createDialog.addEventListener("close", () => {
        document.body.classList.remove(
            "ufdb-create-modal-open"
        );

        createForm.reset();
        createStatus.hidden = true;
        createTrigger.focus();
    });

    createName.addEventListener("input", () => {
        createStatus.hidden = true;
    });

    createDomains.addEventListener("input", () => {
        createStatus.hidden = true;
    });

    createForm.addEventListener("submit", async event => {
        event.preventDefault();
        if (publishing || loading || editorActive || !createDialog.open) return;
        if (pendingPublication()) {
            showCreateStatus("Existe uma publicação não confirmada. Verifique o servidor antes de gravar.");
            return;
        }

        const name = createName.value.trim();
        const content = createDomains.value;
        const reserved = new Set(["checked", "unresolved", "error", "license-status", "cache"]);
        if (!/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(name) || reserved.has(name.toLowerCase())) {
            showCreateStatus("Nome inválido ou reservado. Comece com uma letra ou underline; use letras, números, hífen e underline.");
            createName.focus();
            return;
        }
        if (blacklists.some(item => item.name.toLowerCase() === name.toLowerCase())) {
            showCreateStatus("Já existe uma blacklist com esse nome.");
            createName.focus();
            return;
        }
        if (new TextEncoder().encode(content).length > 256 * 1024) {
            showCreateStatus("O conteúdo excede o limite permitido.");
            return;
        }

        const marker = JSON.stringify({
            operation: "create",
            category: name,
            started_at: new Date().toISOString()
        });
        try {
            localStorage.setItem(pendingKey, marker);
        } catch {
            showCreateStatus("Não foi possível registrar a operação. Criação cancelada.");
            return;
        }
        function releaseMarker() {
            if (localStorage.getItem(pendingKey) === marker) {
                localStorage.removeItem(pendingKey);
            }
        }

        publishing = true;
        let completed = false;
        createSubmit.disabled = true;
        createSubmit.textContent = "Criando...";
        createName.readOnly = true;
        createDomains.readOnly = true;
        createCancel.disabled = true;
        createClose.disabled = true;
        showCreateStatus("Criando blacklist...");

        try {
            const response = await fetch("/api/ufdbguard/blacklists/create", {
                method: "POST",
                credentials: "same-origin",
                cache: "no-store",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({name, content}),
                signal: AbortSignal.timeout(150000)
            });
            const data = await response.json();
            if (!data || typeof data.ok !== "boolean") {
                throw new Error("Resposta administrativa inválida.");
            }
            const message = typeof data.error === "string" ? data.error
                : typeof data.detail === "string" ? data.detail : "Operação não confirmada.";
            assertAdminReply(response.status, data);
            if (isConfirmedAdminBusy(response.status, data)) {
                releaseMarker();
                showCreateStatus("Bloqueio administrativo ocupado. Criação não iniciada. Dados preservados; confira a lista antes de repetir.");
            } else if (response.status === 201 && data.ok === true &&
                data.created === true && data.category === name &&
                data.configured === false && data.applied === false &&
                data.reload_executed === false && data.compiled === (content !== "") &&
                typeof data.sha256 === "string" && /^[a-f0-9]{64}$/.test(data.sha256)) {
                releaseMarker();
                completed = true;
                let notice = `${name}: blacklist criada com sucesso.`;
                if (data.compile_output) notice += " Avisos do compilador: " + String(data.compile_output);
                showPublicationNotice(notice);
            } else if (data.ok === false && (
                [400, 401, 403, 413, 415].includes(response.status) ||
                (response.status === 409 && data.conflict === true && data.created === false) ||
                (response.status === 422 && data.created === false) ||
                (response.status === 503 && data.detail === "Criacao de blacklists desabilitada.")
            )) {
                releaseMarker();
                showCreateStatus("Criação rejeitada: " + message);
            } else {
                throw new Error(message);
            }
        } catch (error) {
            const notice = "Resultado não confirmado: " + error.message +
                " Não repita a operação. Verifique o journal e os logs do servidor.";
            showCreateStatus(notice);
            showPublicationNotice(notice);
        } finally {
            publishing = false;
            createSubmit.disabled = Boolean(pendingPublication());
            createSubmit.textContent = "Criar blacklist";
            createName.readOnly = false;
            createDomains.readOnly = false;
            createCancel.disabled = false;
            createClose.disabled = false;
        }
        if (completed) {
            closeCreateDialog();
            searchElement.value = "";
            const refreshed = await loadBlacklists(name);
            if (!refreshed || !blacklists.some(item => item.name === name)) {
                showPublicationNotice(`${name}: criação confirmada, mas a listagem não foi confirmada. Atualize a página para consultar.`);
            }
        }
    });

    // Habilitar o botao somente apos registrar os eventos.
    createTrigger.disabled = false;
    createTrigger.removeAttribute("aria-disabled");
    createTrigger.removeAttribute("title");


    void loadBlacklists();

})();
