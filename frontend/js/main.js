document.addEventListener("DOMContentLoaded", async () => {
    const logoutBtn = document.getElementById("logoutBtn");
    if (logoutBtn) {
        logoutBtn.addEventListener("click", async () => {
            try {
                const response = await fetch("/api/auth/logout", {
                    method: "POST",
                    credentials: "include"
                });
                if (!response.ok) {
                    throw new Error("Unable to end the current session.");
                }
                window.location.href = "login.html";
            } catch (error) {
                window.alert(error.message || "Unable to contact the sign-out service.");
            }
        });
    }

    function renderHistory(rows) {
        ["recentActivityBody", "historyBody"].forEach((tableId) => {
            const tableBody = document.getElementById(tableId);
            if (!tableBody) return;
            tableBody.replaceChildren();
            if (!rows.length) {
                const row = document.createElement("tr");
                const cell = document.createElement("td");
                cell.colSpan = tableId === "recentActivityBody" ? 5 : 4;
                cell.className = "px-6 py-8 text-center text-sm text-slate-500";
                cell.textContent = "No testing history yet. Start a security test to see it here.";
                row.appendChild(cell);
                tableBody.appendChild(row);
                return;
            }

            rows.slice(0, tableId === "recentActivityBody" ? 5 : rows.length).forEach((scan) => {
                const row = document.createElement("tr");
                row.className = "border-b border-[#E6E673]/50 text-sm";
                const values = [
                    scan.target_url,
                    scan.started_at ? new Date(scan.started_at).toLocaleString() : "Not started",
                    scan.status,
                    String(scan.findings_count)
                ];
                values.forEach((value, index) => {
                    const cell = document.createElement("td");
                    cell.className = `px-6 py-4 ${index === 0 ? "font-medium text-[#26260A]" : "text-slate-600"}`;
                    cell.textContent = value;
                    row.appendChild(cell);
                });
                if (tableId === "recentActivityBody") {
                    const actionCell = document.createElement("td");
                    actionCell.className = "px-6 py-4 text-right";
                    const link = document.createElement("a");
                    link.href = "findings.html";
                    link.className = "font-semibold text-[#4D4D14] hover:underline";
                    link.textContent = "History";
                    actionCell.replaceChildren(link);
                    row.appendChild(actionCell);
                }
                tableBody.appendChild(row);
            });
        });
    }

    try {
        const response = await fetch("/api/dashboard", { credentials: "include" });
        if (response.status === 401) {
            window.location.replace("login.html");
            return;
        }
        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.message || "Unable to load your account.");
        }

        const userName = data.user.name;
        const initials = userName
            .trim()
            .split(/\s+/)
            .map((part) => part[0])
            .join("")
            .slice(0, 2)
            .toUpperCase() || "U";

        const welcomeHeading = document.getElementById("welcomeHeading");
        if (welcomeHeading) welcomeHeading.textContent = `Welcome back, ${userName}`;
        ["sidebarUserName", "headerUserName"].forEach((id) => {
            const element = document.getElementById(id);
            if (element) element.textContent = userName;
        });
        ["userInitials", "headerUserInitials"].forEach((id) => {
            const element = document.getElementById(id);
            if (element) element.textContent = initials;
        });
        const stats = data.stats;
        [
            ["statTotalScans", stats.total_scans],
            ["statCompletedScans", stats.completed_scans],
            ["statFindings", stats.findings_count]
        ].forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (element) element.textContent = String(value);
        });
        renderHistory(data.history);
    } catch (error) {
        const welcomeHeading = document.getElementById("welcomeHeading");
        if (welcomeHeading) welcomeHeading.textContent = error.message || "Unable to load your account.";
        // historyBody is a <tbody>: setting textContent on it produced
        // invalid table markup. Render a proper row instead, with the
        // correct column count for the page it is on.
        const historyBody = document.getElementById("historyBody");
        if (historyBody) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");
            cell.colSpan = 4;
            cell.className = "px-6 py-8 text-center text-sm text-slate-500";
            cell.textContent = error.message || "Unable to load testing history.";
            row.appendChild(cell);
            historyBody.replaceChildren(row);
        }
    }
});
