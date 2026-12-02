"use strict";

/* VICI CRYPT — browser-side encryption + Supabase messaging */

const SUPABASE_URL = "https://ahdbsyqwdahanbcoaixv.supabase.co";
const SUPABASE_PUBLISHABLE_KEY = "sb_publishable_iUIrW6lsmuNLG1VuZRZPyQ_LdyTQRBt";

const ROOM_SALT = new TextEncoder().encode("VICI-CRYPT-ROOM-V1");
const ROOM_INFO = new TextEncoder().encode("room-encryption");

let supabaseClient = null;
let authMode = "signup";
let activeRoomId = null;
let activeRoomKey = null;
let activeRoomCode = null;
let activeUsername = null;
let currentUser = null;
let messagePollTimer = null;
let lastMessageIds = new Set();

const $ = (id) => document.getElementById(id);

const authSection = $("auth-section");
const roomSection = $("room-section");
const authForm = $("auth-form");
const roomForm = $("room-form");
const messagesElement = $("messages");


/* =========================================
   MESSAGE DISPLAY HELPERS
========================================= */

function showMessage(element, message = "", isError = false) {
    if (!element) return;

    element.textContent = message;
    element.classList.toggle("error", Boolean(isError));
}

function showAuthMessage(message, error = false) {
    showMessage($("auth-message"), message, error);
}

function showRoomMessage(message, error = false) {
    showMessage($("form-message"), message, error);
}

function showChatMessage(message, error = false) {
    showMessage($("chat-message"), message, error);
}

function setBusy(button, busy, busyText) {
    if (!button) return;

    if (busy) {
        button.dataset.originalText = button.textContent;
        button.textContent = busyText || "Please wait…";
    } else if (button.dataset.originalText) {
        button.textContent = button.dataset.originalText;
        delete button.dataset.originalText;
    }

    button.disabled = busy;
}


/* =========================================
   AUTHENTICATION
========================================= */

function setAuthMode(mode) {
    authMode = mode;

    $("show-signup").classList.toggle("active", mode === "signup");
    $("show-login").classList.toggle("active", mode === "login");

    $("auth-submit-label").textContent =
        mode === "signup" ? "Create account →" : "Log in →";

    $("auth-password").autocomplete =
        mode === "signup" ? "new-password" : "current-password";

    showAuthMessage("");
}

function showSignedInUser(user) {
    currentUser = user;

    authSection.hidden = true;
    roomSection.hidden = false;

    $("signed-in-email").textContent = user.email || "";
}

function clearActiveRoom() {
    if (messagePollTimer) {
        clearInterval(messagePollTimer);
    }

    messagePollTimer = null;

    activeRoomId = null;
    activeRoomKey = null;
    activeRoomCode = null;
    activeUsername = null;

    lastMessageIds = new Set();

    $("chat-section").hidden = true;
    $("room-lobby").hidden = false;

    $("created-code-panel").hidden = true;
    $("created-room-code").textContent = "";

    $("messages").replaceChildren();
    $("participants").replaceChildren();

    showChatMessage("");
}

function showSignedOutUser() {
    clearActiveRoom();

    currentUser = null;

    authSection.hidden = false;
    roomSection.hidden = true;

    showAuthMessage("");
}


/* =========================================
   VICI CRYPT ENCRYPTION ENGINE
========================================= */

const VICI_CRYPTO = {

    async hashRoomCode(roomCode) {

        const bytes = new TextEncoder().encode(
            roomCode.trim().toLowerCase()
        );

        const digest = await crypto.subtle.digest(
            "SHA-256",
            bytes
        );

        return Array.from(
            new Uint8Array(digest),
            b => b.toString(16).padStart(2, "0")
        ).join("");
    },


    generateRoomCode() {

        const bytes = crypto.getRandomValues(
            new Uint8Array(16)
        );

        return Array.from(
            bytes,
            b => b.toString(16).padStart(2, "0")
        ).join("");
    },


    async deriveRoomKey(roomCode) {

        const material = await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(roomCode.trim().toLowerCase()),
            "HKDF",
            false,
            ["deriveKey"]
        );

        return crypto.subtle.deriveKey(
            {
                name: "HKDF",
                hash: "SHA-256",
                salt: ROOM_SALT,
                info: ROOM_INFO
            },
            material,
            {
                name: "AES-GCM",
                length: 256
            },
            false,
            ["encrypt", "decrypt"]
        );
    },


    async encryptText(text, key) {

        const iv = crypto.getRandomValues(
            new Uint8Array(12)
        );

        const encrypted = await crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv
            },
            key,
            new TextEncoder().encode(text)
        );

        return {
            iv: Array.from(iv),
            ciphertext: Array.from(
                new Uint8Array(encrypted)
            )
        };
    },


    async decryptText(payload, key) {

        if (
            !payload ||
            !Array.isArray(payload.iv) ||
            !Array.isArray(payload.ciphertext)
        ) {
            throw new Error("Invalid encrypted message format.");
        }

        const decrypted = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: new Uint8Array(payload.iv)
            },
            key,
            new Uint8Array(payload.ciphertext)
        );

        return new TextDecoder().decode(decrypted);
    }
};


/* =========================================
   ENCRYPTED PAYLOAD PARSER
========================================= */

function parseEncryptedPayload(value) {

    const payload =
        typeof value === "string"
            ? JSON.parse(value)
            : value;

    if (
        !payload ||
        !Array.isArray(payload.iv) ||
        !Array.isArray(payload.ciphertext)
    ) {
        throw new Error(
            "Encrypted data is not in the expected VICI CRYPT format."
        );
    }

    return payload;
}


/* =========================================
   CURRENT USER
========================================= */

async function getSessionUser() {

    const { data, error } =
        await supabaseClient.auth.getUser();

    if (error) throw error;

    if (!data.user) {
        throw new Error("Please log in again.");
    }

    currentUser = data.user;

    return data.user;
}


/* =========================================
   SIGNUP AND LOGIN
========================================= */

async function authenticate(event) {

    event.preventDefault();

    const submit = authForm.querySelector(
        'button[type="submit"]'
    );

    const email = $("auth-email").value.trim();
    const password = $("auth-password").value;

    setBusy(submit, true, "Please wait…");

    showAuthMessage("");

    try {

        const result =
            authMode === "signup"
                ? await supabaseClient.auth.signUp({
                    email,
                    password
                })
                : await supabaseClient.auth.signInWithPassword({
                    email,
                    password
                });

        if (result.error) {
            throw result.error;
        }

        if (result.data.session && result.data.user) {

            showSignedInUser(result.data.user);
            showAuthMessage("");

        } else if (authMode === "signup") {

            showAuthMessage(
                "Account created. Check your email if confirmation is enabled, then log in."
            );

            setAuthMode("login");

        } else {

            showAuthMessage(
                "Login completed, but no active session was returned.",
                true
            );
        }

    } catch (error) {

        showAuthMessage(
            error.message || "Authentication failed.",
            true
        );

    } finally {

        setBusy(submit, false);
    }
}


/* =========================================
   CREATE ROOM
========================================= */

async function createRoom() {

    const button = $("create-room");

    setBusy(button, true, "Creating…");

    showRoomMessage("");

    try {

        const user = await getSessionUser();

        const username = $("username").value.trim();

        if (!username) {
            throw new Error("Enter a username first.");
        }

        const roomCode = VICI_CRYPTO.generateRoomCode();

        const roomKey =
            await VICI_CRYPTO.deriveRoomKey(roomCode);

        const codeHash =
            await VICI_CRYPTO.hashRoomCode(roomCode);

        const encryptedUsername = JSON.stringify(
            await VICI_CRYPTO.encryptText(username, roomKey)
        );

        const { data, error } = await supabaseClient.rpc(
            "create_chat_room",
            {
                p_room_code_hash: codeHash,
                p_encrypted_username: encryptedUsername
            }
        );

        if (error) throw error;

        if (!data) {
            throw new Error(
                "Room was created without returning a room ID."
            );
        }

        await enterRoom(
            data,
            roomKey,
            roomCode,
            username,
            true,
            user
        );

    } catch (error) {

        showRoomMessage(
            error.message || "Could not create room.",
            true
        );

    } finally {

        setBusy(button, false);
    }
}


/* =========================================
   JOIN ROOM
========================================= */

async function joinRoom(event) {

    event.preventDefault();

    const button = $("join-room");

    setBusy(button, true, "Joining…");

    showRoomMessage("");

    try {

        const user = await getSessionUser();

        const username = $("username").value.trim();

        const roomCode =
            $("room-code").value.trim().toLowerCase();

        if (!username) {
            throw new Error("Enter a username.");
        }

        if (!/^[a-f0-9]{32}$/.test(roomCode)) {

            throw new Error(
                "Room code must be the 32-character code shared by the room creator."
            );
        }

        const roomKey =
            await VICI_CRYPTO.deriveRoomKey(roomCode);

        const codeHash =
            await VICI_CRYPTO.hashRoomCode(roomCode);

        const encryptedUsername = JSON.stringify(
            await VICI_CRYPTO.encryptText(username, roomKey)
        );

        const { data, error } = await supabaseClient.rpc(
            "join_chat_room",
            {
                p_room_code_hash: codeHash,
                p_encrypted_username: encryptedUsername
            }
        );

        if (error) throw error;

        if (!data) {
            throw new Error("Room was not found.");
        }

        await enterRoom(
            data,
            roomKey,
            roomCode,
            username,
            false,
            user
        );

    } catch (error) {

        showRoomMessage(
            error.message || "Could not join room.",
            true
        );

    } finally {

        setBusy(button, false);
    }
}


/* =========================================
   ENTER ROOM
========================================= */

async function enterRoom(
    roomId,
    roomKey,
    roomCode,
    username,
    created,
    user
) {

    activeRoomId = roomId;
    activeRoomKey = roomKey;
    activeRoomCode = roomCode;
    activeUsername = username;

    currentUser = user;

    $("room-lobby").hidden = true;
    $("chat-section").hidden = false;

    $("chat-room-title").textContent =
        "Room " + String(roomId).slice(0, 8);

    $("created-code-panel").hidden = !created;

    if (created) {
        $("created-room-code").textContent = roomCode;
    }

    $("messages").replaceChildren();

    $("messages").innerHTML =
        '<p class="empty-state">Loading encrypted messages…</p>';

    lastMessageIds = new Set();

    await Promise.all([
        loadMessages(),
        loadParticipants()
    ]);

    if (messagePollTimer) {
        clearInterval(messagePollTimer);
    }

    messagePollTimer = setInterval(() => {

        loadMessages().catch(err =>
            showChatMessage(err.message, true)
        );

        loadParticipants().catch(() => {});

    }, 4000);
}


/* =========================================
   RENDER ENCRYPTED MESSAGE
========================================= */

function renderMessage(row, encryptedText) {

    const wrapper = document.createElement("article");

    wrapper.className =
        "message" +
        (
            row.sender_id === currentUser?.id
                ? " mine"
                : ""
        );

    wrapper.dataset.messageId = row.id;


    // Message metadata

    const meta = document.createElement("div");

    meta.className = "message-meta";

    const sender = document.createElement("span");

    sender.textContent =
        row.sender_id === currentUser?.id
            ? "You"
            : "Room member";

    const time = document.createElement("time");

    const date = new Date(row.created_at);

    time.textContent =
        Number.isNaN(date.getTime())
            ? ""
            : date.toLocaleTimeString(
                [],
                {
                    hour: "2-digit",
                    minute: "2-digit"
                }
            );

    meta.append(sender, time);


    // IMPORTANT:
    // Display encrypted JSON instead of plaintext.

    const bubble = document.createElement("pre");

    bubble.className =
        "message-bubble encrypted-message";

    bubble.textContent = encryptedText;


    // Three-dot message menu

    const tools = document.createElement("details");

    tools.className = "message-tools";

    const summary = document.createElement("summary");

    summary.textContent = "⋮";

    summary.setAttribute(
        "aria-label",
        "Message options"
    );


    // Copy encrypted message button

    const copyButton = document.createElement("button");

    copyButton.type = "button";

    copyButton.textContent = "Copy encrypted";

    copyButton.addEventListener("click", async () => {

        try {

            await navigator.clipboard.writeText(
                encryptedText
            );

            copyButton.textContent = "Copied";

        } catch {

            copyButton.textContent =
                "Clipboard unavailable";
        }
    });

    tools.append(summary, copyButton);

    wrapper.append(meta, bubble, tools);

    return wrapper;
}


/* =========================================
   LOAD MESSAGES
   IMPORTANT: NO AUTOMATIC DECRYPTION
========================================= */

async function loadMessages() {

    if (!activeRoomId) return;

    const { data, error } = await supabaseClient
        .from("encrypted_messages")
        .select(
            "id,room_id,sender_id,ciphertext,created_at"
        )
        .eq("room_id", activeRoomId)
        .order("created_at", {
            ascending: true
        })
        .limit(100);

    if (error) throw error;

    const rows = data || [];


    // Empty conversation

    if (rows.length === 0) {

        messagesElement.replaceChildren();

        const empty = document.createElement("p");

        empty.className = "empty-state";

        empty.textContent =
            "No messages yet. Send the first message.";

        messagesElement.append(empty);

        lastMessageIds = new Set();

        return;
    }


    // Find messages that have not been displayed yet

    const newRows = rows.filter(
        row => !lastMessageIds.has(row.id)
    );


    for (const row of newRows) {

        let encryptedText;

        try {

            // Read encrypted JSON from Supabase.
            // DO NOT decrypt it here.

            const encryptedPayload =
                parseEncryptedPayload(row.ciphertext);

            encryptedText = JSON.stringify(
                encryptedPayload,
                null,
                2
            );

        } catch {

            encryptedText = String(row.ciphertext);
        }


        // Remove empty conversation message

        const existingEmpty =
            messagesElement.querySelector(".empty-state");

        if (existingEmpty) {
            existingEmpty.remove();
        }


        // Display encrypted JSON in chat

        messagesElement.append(
            renderMessage(row, encryptedText)
        );

        lastMessageIds.add(row.id);
    }


    if (newRows.length) {

        messagesElement.scrollTop =
            messagesElement.scrollHeight;
    }
}


/* =========================================
   LOAD PARTICIPANTS
========================================= */

async function loadParticipants() {

    if (!activeRoomId || !activeRoomKey) return;

    const { data, error } = await supabaseClient
        .from("room_members")
        .select("user_id,encrypted_username")
        .eq("room_id", activeRoomId);

    if (error) throw error;

    const list = $("participants");

    list.replaceChildren();

    for (const member of (data || [])) {

        const item = document.createElement("li");

        try {

            // Usernames are decrypted only for the
            // participant list, not for chat messages.

            const username =
                await VICI_CRYPTO.decryptText(
                    parseEncryptedPayload(
                        member.encrypted_username
                    ),
                    activeRoomKey
                );

            item.textContent =
                username +
                (
                    member.user_id === currentUser?.id
                        ? " (you)"
                        : ""
                );

        } catch {

            item.textContent = "Encrypted participant";
        }

        list.append(item);
    }


    if (!list.children.length) {

        const item = document.createElement("li");

        item.className = "muted";

        item.textContent = "No participants found.";

        list.append(item);
    }
}


/* =========================================
   SEND ENCRYPTED MESSAGE
========================================= */

async function sendMessage(event) {

    event.preventDefault();

    const input = $("message-input");

    const button = $("send-message");

    const message = input.value.trim();

    if (
        !message ||
        !activeRoomId ||
        !activeRoomKey
    ) {
        return;
    }

    setBusy(button, true, "Sending…");

    showChatMessage("");

    try {

        const user = await getSessionUser();


        // Encrypt plaintext before sending to Supabase.

        const encrypted =
            await VICI_CRYPTO.encryptText(
                message,
                activeRoomKey
            );


        // Only encrypted JSON is inserted into the database.

        const { error } = await supabaseClient
            .from("encrypted_messages")
            .insert({

                room_id: activeRoomId,

                sender_id: user.id,

                ciphertext: JSON.stringify(encrypted)

            });

        if (error) throw error;

        input.value = "";

        await loadMessages();

    } catch (error) {

        showChatMessage(
            error.message || "Message could not be sent.",
            true
        );

    } finally {

        setBusy(button, false);

        input.focus();
    }
}


/* =========================================
   MANUAL DECRYPTION PANEL
========================================= */

async function decryptPastedMessage() {

    const output = $("decrypt-output");

    output.textContent = "";

    try {

        if (!activeRoomKey) {

            throw new Error(
                "Join a room before decrypting."
            );
        }

        const payload = parseEncryptedPayload(
            $("decrypt-input").value.trim()
        );


        // Decryption happens ONLY after the user clicks
        // the Decrypt button.

        output.textContent =
            await VICI_CRYPTO.decryptText(
                payload,
                activeRoomKey
            );

    } catch (error) {

        output.textContent =
            error.message || "Could not decrypt this message.";
    }
}


/* =========================================
   COPY ROOM CODE
========================================= */

async function copyRoomCode() {

    try {

        await navigator.clipboard.writeText(
            activeRoomCode || ""
        );

        $("copy-room-code").textContent = "Copied";

        setTimeout(
            () => {
                $("copy-room-code").textContent = "Copy";
            },
            1500
        );

    } catch {

        showChatMessage(
            "Clipboard access was blocked by the browser. Select and copy the room code manually.",
            true
        );
    }
}


/* =========================================
   LOGOUT
========================================= */

async function logout() {

    clearActiveRoom();

    const { error } =
        await supabaseClient.auth.signOut();

    if (error) {
        showRoomMessage(error.message, true);
    }

    showSignedOutUser();
}


/* =========================================
   INITIALIZE APPLICATION
========================================= */

async function initializeApp() {

    if (!window.supabase?.createClient) {

        showAuthMessage(
            "Supabase library failed to load. Check your internet connection and refresh.",
            true
        );

        return;
    }


    if (!window.isSecureContext || !crypto?.subtle) {

        showAuthMessage(
            "Web Crypto requires localhost or HTTPS. Open the app at http://127.0.0.1:5000.",
            true
        );

        return;
    }


    // Initialize Supabase

    supabaseClient = window.supabase.createClient(
        SUPABASE_URL,
        SUPABASE_PUBLISHABLE_KEY
    );


    // Authentication buttons

    $("show-signup").addEventListener(
        "click",
        () => setAuthMode("signup")
    );

    $("show-login").addEventListener(
        "click",
        () => setAuthMode("login")
    );


    // Form events

    authForm.addEventListener(
        "submit",
        authenticate
    );

    roomForm.addEventListener(
        "submit",
        joinRoom
    );


    // Room buttons

    $("create-room").addEventListener(
        "click",
        createRoom
    );

    $("logout-button").addEventListener(
        "click",
        logout
    );

    $("leave-room").addEventListener(
        "click",
        clearActiveRoom
    );


    // Messaging events

    $("message-form").addEventListener(
        "submit",
        sendMessage
    );


    // Manual decryption

    $("decrypt-button").addEventListener(
        "click",
        decryptPastedMessage
    );


    // Copy room code

    $("copy-room-code").addEventListener(
        "click",
        copyRoomCode
    );


    // Restore existing authentication session

    const { data, error } =
        await supabaseClient.auth.getSession();

    if (error) {

        showAuthMessage(error.message, true);

        return;
    }

    if (data.session?.user) {

        showSignedInUser(data.session.user);

    } else {

        showSignedOutUser();
    }


    // Listen for authentication changes

    supabaseClient.auth.onAuthStateChange(
        (_event, session) => {

            if (session?.user) {

                showSignedInUser(session.user);

            } else {

                showSignedOutUser();
            }
        }
    );
}


/* =========================================
   START APPLICATION
========================================= */

initializeApp();