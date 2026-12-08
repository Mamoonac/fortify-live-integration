document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("newScanForm");
    const checks = Array.from(document.querySelectorAll(".scan-check"));
    const selectedCount = document.getElementById("selectedCount");
    const scanAlert = document.getElementById("scanAlert");

    function updateSelectedCount() {
        if (!selectedCount) return;
        const checkedCount = checks.filter((checkbox) => checkbox.checked).length;
        selectedCount.textContent = `${checkedCount} of ${checks.length} selected`;
    }

    checks.forEach((checkbox) => checkbox.addEventListener("change", updateSelectedCount));
    updateSelectedCount();

    if (!form) return;
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const targetInput = document.getElementById("targetUrl");
        const urlError = document.getElementById("urlError");
        const checksError = document.getElementById("checksError");
        const authError = document.getElementById("authError");
        const authAgree = document.getElementById("authAgree");
        const targetUrl = targetInput.value.trim();
        const selectedChecks = checks.filter((checkbox) => checkbox.checked).map((checkbox) => checkbox.value);
        const authorizedTesting = authAgree ? authAgree.checked : false;
        urlError.classList.add("hidden");
        checksError.classList.add("hidden");
        if (authError) authError.classList.add("hidden");
        targetInput.classList.remove("border-red-500");

        try {
            const parsed = new URL(targetUrl);
            if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
                throw new Error("Please enter a valid HTTP or HTTPS URL.");
            }
        } catch (error) {
            urlError.textContent = error.message || "Please enter a valid HTTP or HTTPS URL.";
            urlError.classList.remove("hidden");
            targetInput.classList.add("border-red-500");
            return;
        }
        if (!selectedChecks.length) {
            checksError.textContent = "Please select at least one security check.";
            checksError.classList.remove("hidden");
            return;
        }
        if (!authorizedTesting) {
            if (authError) {
                authError.textContent = "Confirm that you own this website or have permission to scan it.";
                authError.classList.remove("hidden");
            }
            return;
        }

        try {
            const response = await fetch("/api/scans", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "include",
                body: JSON.stringify({ target_url: targetUrl, checks: selectedChecks, authorized_testing: authorizedTesting })
            });
            const data = await response.json().catch(() => ({}));
            if (response.status === 401) {
                window.location.replace("login.html");
                return;
            }
            if (!response.ok) {
                throw new Error(data.message || "Unable to save this scan.");
            }

            // The scan runs synchronously on the server, so report its
            // real outcome instead of "pending execution".
            const failed = data.status === "failed";
            scanAlert.textContent = data.message || (failed ? "The scan could not complete successfully." : "Scan completed successfully.");
            scanAlert.className = failed
                ? "mb-5 p-3.5 rounded-lg text-sm font-medium bg-red-50 text-red-700 border border-red-200"
                : "mb-5 p-3.5 rounded-lg text-sm font-medium bg-[#FFFFF4] text-[#26260A] border border-[#E6E673]";
            // Delay the redirect so the message above is actually seen.
            // The old code redirected immediately, so it never appeared.
            window.setTimeout(() => { window.location.href = "findings.html"; }, 1200);
        } catch (error) {
            scanAlert.textContent = error.message || "Unable to save this scan. Please try again.";
            scanAlert.className = "mb-5 p-3.5 rounded-lg text-sm font-medium bg-red-50 text-red-700 border border-red-200";
        }
    });
});
