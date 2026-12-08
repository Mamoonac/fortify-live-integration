document.addEventListener("DOMContentLoaded", () => {
    const gmailRegex = /^[^\s@]+@gmail\.com$/i;
    const generalEmailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    let codeSentToEmail = null;
    let verifiedEmail = null;

    function showError(inputId, errorId, message) {
        const input = document.getElementById(inputId);
        const errorEl = document.getElementById(errorId);
        if (input) input.classList.add("border-red-500");
        if (errorEl) {
            errorEl.textContent = message;
            errorEl.classList.remove("hidden");
        }
    }

    function clearError(inputId, errorId) {
        const input = document.getElementById(inputId);
        const errorEl = document.getElementById(errorId);
        if (input) input.classList.remove("border-red-500");
        if (errorEl) {
            errorEl.textContent = "";
            errorEl.classList.add("hidden");
        }
    }

    function showAlert(message, type = "error") {
        const alertBox = document.getElementById("formAlert");
        if (!alertBox) return;
        alertBox.textContent = message;
        alertBox.className = type === "success"
            ? "mb-4 p-3 rounded-lg text-sm font-medium bg-emerald-50 text-emerald-700 border border-emerald-200"
            : "mb-4 p-3 rounded-lg text-sm font-medium bg-red-50 text-red-700 border border-red-200";
    }

    async function readResponse(response) {
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(data.message || "The request could not be completed.");
        }
        return data;
    }

    const sendCodeBtn = document.getElementById("sendCodeBtn");
    const emailInput = document.getElementById("email");
    const verificationCodeStep = document.getElementById("verificationCodeStep");
    const registerForm = document.getElementById("registerForm");
    const emailVerificationStep = document.getElementById("emailVerificationStep");

    if (emailInput && sendCodeBtn) {
        emailInput.addEventListener("input", () => {
            const currentEmail = emailInput.value.trim().toLowerCase();
            if (codeSentToEmail && currentEmail !== codeSentToEmail) {
                codeSentToEmail = null;
                verificationCodeStep.classList.add("hidden");
                document.getElementById("otpStatus").classList.add("hidden");
                document.getElementById("verificationCode").value = "";
            }
        });

        sendCodeBtn.addEventListener("click", async () => {
            const email = emailInput.value.trim();
            const otpStatus = document.getElementById("otpStatus");
            clearError("email", "emailError");
            codeSentToEmail = null;
            if (!gmailRegex.test(email)) {
                showError("email", "emailError", "Please enter a valid @gmail.com address.");
                return;
            }

            sendCodeBtn.disabled = true;
            try {
                const response = await fetch("/api/auth/send-code", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    credentials: "include",
                    body: JSON.stringify({ email })
                });
                const data = await readResponse(response);
                codeSentToEmail = email.toLowerCase();
                otpStatus.textContent = data.message;
                otpStatus.classList.remove("hidden");
                verificationCodeStep.classList.remove("hidden");
                document.getElementById("verificationCode").focus();
            } catch (error) {
                showAlert(error.message || "Unable to send the verification code.");
            } finally {
                sendCodeBtn.disabled = false;
            }
        });
    }

    const verifyCodeBtn = document.getElementById("verifyCodeBtn");
    if (verifyCodeBtn) {
        verifyCodeBtn.addEventListener("click", async () => {
            const email = emailInput.value.trim();
            const code = document.getElementById("verificationCode").value.trim();
            clearError("email", "emailError");
            clearError("verificationCode", "verificationCodeError");
            if (!codeSentToEmail || email.toLowerCase() !== codeSentToEmail) {
                showError("email", "emailError", "Send a new code to this Gmail address first.");
                return;
            }
            if (!/^\d{6}$/.test(code)) {
                showError("verificationCode", "verificationCodeError", "Enter the 6-digit code from your email.");
                return;
            }

            verifyCodeBtn.disabled = true;
            try {
                const response = await fetch("/api/auth/verify-code", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    credentials: "include",
                    body: JSON.stringify({ email, verification_code: code })
                });
                const data = await readResponse(response);
                verifiedEmail = email.toLowerCase();
                document.getElementById("verifiedEmail").textContent = verifiedEmail;
                document.getElementById("stepIndicator").textContent = "Step 2 of 2 · Account details";
                document.getElementById("registerHeading").textContent = "Complete your account";
                document.getElementById("registerInstructions").textContent = "Your email is verified. Set your name and password to finish.";
                emailVerificationStep.classList.add("hidden");
                registerForm.classList.remove("hidden");
                showAlert(data.message, "success");
                document.getElementById("fullName").focus();
            } catch (error) {
                showError("verificationCode", "verificationCodeError", error.message || "The verification code could not be confirmed.");
            } finally {
                verifyCodeBtn.disabled = false;
            }
        });
    }

    const changeEmailBtn = document.getElementById("changeEmailBtn");
    if (changeEmailBtn) {
        changeEmailBtn.addEventListener("click", () => {
            // Reset the whole verification state. Previously
            // codeSentToEmail and the code step stayed set, so the
            // old code step remained visible and a code sent to the
            // previous address could still be accepted for a new one.
            verifiedEmail = null;
            codeSentToEmail = null;
            document.getElementById("verificationCode").value = "";
            document.getElementById("verificationCodeStep").classList.add("hidden");
            document.getElementById("otpStatus").classList.add("hidden");
            registerForm.classList.add("hidden");
            emailVerificationStep.classList.remove("hidden");
            document.getElementById("stepIndicator").textContent = "Step 1 of 2 · Verify your email";
            document.getElementById("registerHeading").textContent = "Create your account";
            document.getElementById("registerInstructions").textContent = "Verify your Gmail address to continue to registration.";
            document.getElementById("formAlert").classList.add("hidden");
            emailInput.focus();
        });
    }

    const loginForm = document.getElementById("loginForm");
    if (loginForm) {
        loginForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            const email = document.getElementById("email").value.trim();
            const password = document.getElementById("password").value;
            const robotCheck = document.getElementById("notRobotCheck").checked;
            clearError("email", "emailError");
            clearError("password", "passwordError");
            clearError("notRobotCheck", "notRobotCheckError");

            if (!generalEmailRegex.test(email)) {
                showError("email", "emailError", "Please enter a valid email address.");
                return;
            }
            if (password.length < 8) {
                showError("password", "passwordError", "Password must be at least 8 characters.");
                return;
            }
            if (!robotCheck) {
                showError("notRobotCheck", "notRobotCheckError", "Please confirm 'I'm not a robot'.");
                return;
            }

            try {
                await readResponse(await fetch("/api/auth/login", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    credentials: "include",
                    body: JSON.stringify({ email, password, robot_check: robotCheck })
                }));
                showAlert("Signed in successfully! Redirecting...", "success");
                window.location.href = "index.html";
            } catch (error) {
                showAlert(error.message || "Unable to sign in.");
            }
        });
    }

    if (registerForm) {
        registerForm.addEventListener("submit", async (event) => {
            event.preventDefault();

            const fullName = document.getElementById("fullName").value.trim();
            const password = document.getElementById("password").value;
            const confirmPassword = document.getElementById("confirmPassword").value;
            const notRobot = document.getElementById("notRobotCheck").checked;
            const authAgree = document.getElementById("authAgree").checked;
            [
                ["fullName", "fullNameError"],
                ["password", "passwordError"],
                ["confirmPassword", "confirmPasswordError"],
                ["notRobotCheck", "notRobotCheckError"],
                ["authAgree", "authAgreeError"]
            ].forEach(([inputId, errorId]) => clearError(inputId, errorId));

            let valid = Boolean(verifiedEmail);
            if (!verifiedEmail) {
                showAlert("Verify your Gmail address before creating an account.");
            }
            if (fullName.length < 2 || fullName.length > 100) {
                showError("fullName", "fullNameError", "Full name must be between 2 and 100 characters.");
                valid = false;
            }
            if (password.length < 8) {
                showError("password", "passwordError", "Password must be at least 8 characters.");
                valid = false;
            }
            if (password !== confirmPassword) {
                showError("confirmPassword", "confirmPasswordError", "Passwords do not match.");
                valid = false;
            }
            if (!notRobot) {
                showError("notRobotCheck", "notRobotCheckError", "Please confirm 'I'm not a robot'.");
                valid = false;
            }
            if (!authAgree) {
                showError("authAgree", "authAgreeError", "You must confirm authorized testing consent.");
                valid = false;
            }
            if (!valid) {
                showAlert("Please complete all required fields and verifications.");
                return;
            }

            try {
                const response = await fetch("/api/auth/register", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    credentials: "include",
                    body: JSON.stringify({
                        full_name: fullName,
                        email: verifiedEmail,
                        password,
                        robot_check: notRobot,
                        authorized_testing: authAgree
                    })
                });
                const data = await readResponse(response);
                showAlert(`${data.message} Redirecting to sign in...`, "success");
                setTimeout(() => { window.location.href = "login.html"; }, 700);
            } catch (error) {
                showAlert(error.message || "Registration failed.");
            }
        });
    }
});
