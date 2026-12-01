// VICI CRYPT - Authentication

const authForm = document.getElementById("auth-form");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const submitButton = document.getElementById("submit-button");
const authMessage = document.getElementById("auth-message");

const loginTab = document.getElementById("login-tab");
const signupTab = document.getElementById("signup-tab");
const togglePassword = document.getElementById("toggle-password");

let authMode = "login";

function showAuthMessage(message, type = "info") {
    authMessage.textContent = message;
    authMessage.className = `status-message ${type}`;
}

function setAuthMode(mode) {
    authMode = mode;

    const isLogin = mode === "login";

    loginTab.classList.toggle("active", isLogin);
    signupTab.classList.toggle("active", !isLogin);

    document.getElementById("form-title").textContent =
        isLogin ? "Welcome back" : "Create your account";

    document.getElementById("form-subtitle").textContent =
        isLogin
            ? "Sign in to access your private space."
            : "Create an account to start communicating privately.";

    submitButton.textContent =
        isLogin ? "Sign in securely" : "Create account";

    passwordInput.autocomplete =
        isLogin ? "current-password" : "new-password";

    showAuthMessage("");
}

loginTab.addEventListener("click", () => setAuthMode("login"));
signupTab.addEventListener("click", () => setAuthMode("signup"));

togglePassword.addEventListener("click", () => {
    const isPassword = passwordInput.type === "password";

    passwordInput.type = isPassword ? "text" : "password";
    togglePassword.textContent = isPassword ? "Hide" : "Show";
});

authForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const email = emailInput.value.trim();
    const password = passwordInput.value;

    if (!email || !password) {
        showAuthMessage("Enter your email and password.", "error");
        return;
    }

    submitButton.disabled = true;
    submitButton.textContent =
        authMode === "login" ? "Signing in..." : "Creating account...";

    showAuthMessage("");

    try {
        let result;

        if (authMode === "signup") {
            result = await supabaseClient.auth.signUp({
                email,
                password
            });

            if (result.error) {
                throw result.error;
            }

            if (!result.data.session) {
                showAuthMessage(
                    "Account created. Check your email for the verification link, then sign in.",
                    "success"
                );

                setAuthMode("login");
                return;
            }

        } else {
            result = await supabaseClient.auth.signInWithPassword({
                email,
                password
            });

            if (result.error) {
                throw result.error;
            }
        }

        window.location.replace("/chat");

    } catch (error) {
        console.error("Authentication error:", error);

        showAuthMessage(
            error.message || "Authentication failed. Please try again.",
            "error"
        );

    } finally {
        submitButton.disabled = false;
        submitButton.textContent =
            authMode === "login" ? "Sign in securely" : "Create account";
    }
});

// If already authenticated, go directly to the chat page.
async function checkExistingSession() {
    const { data, error } =
        await supabaseClient.auth.getSession();

    if (error) {
        console.error("Session check error:", error);
        return;
    }

    if (data.session) {
        window.location.replace("/chat");
    }
}

checkExistingSession();