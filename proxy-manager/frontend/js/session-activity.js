// Passive polling does not extend the session. No token is accessible to JS.
(() => {
    let pending = false;
    let busy = false;
    let expired = false;
    let lastRequest = 0;
    async function check(activity) {
        if (busy || expired || document.visibilityState !== "visible") return;
        busy = true;
        lastRequest = Date.now();
        if (activity) pending = false;
        try {
            const response = await fetch(activity ? "/api/session/activity" : "/api/session/status", {
                method: activity ? "POST" : "GET",
                credentials: "same-origin", cache: "no-store",
                signal: AbortSignal.timeout(5000)
            });
            if (response.status === 401) {
                expired = true;
                // Do not automatically discard an edit or abort an administrative request.
                window.alert("Sessão expirada. Preserve eventuais rascunhos e verifique operações em andamento antes de sair e entrar novamente.");
            } else if (!response.ok && activity) pending = true;
        } catch (_) {
            if (activity) pending = true;
        } finally { busy = false; }
    }
    function interaction(event) {
        if (!event.isTrusted || document.visibilityState !== "visible" || expired) return;
        pending = true;
        if (Date.now() - lastRequest >= 30000) void check(true);
    }
    for (const event of ["pointerdown", "keydown", "input", "wheel"]) {
        document.addEventListener(event, interaction, {passive: true});
    }
    setInterval(() => { if (pending || Date.now()-lastRequest >= 60000) void check(pending); }, 30000);
    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") { pending = false; void check(false); }
    });
})();
