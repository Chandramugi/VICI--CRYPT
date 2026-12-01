// =====================================================
// VICI CRYPT - CHAT APPLICATION
// =====================================================

const $ = (id) => document.getElementById(id);

let currentUser = null;
let currentRoomId = null;
let currentRoomCode = null;
let currentRoomKey = null;
let currentUsername = null;

let messagePolling = null;
let participantPolling = null;

let displayedMessageIds = new Set();

// =====================================================
// AUTHENTICATION
// =====================================================

async function initializeChat() {
    try {
        const { data, error } =
            await supabaseClient.auth.getSession();

        if (error) throw error;

        if (!data.session) {
            window.location.replace("/login");
            return;
        }

        currentUser = data.session.user;

        $("user-email").textContent =
            currentUser.email || "Authenticated user";

        $("page-heading").textContent = "Your workspace";

    } catch (error) {
        console.error("Authentication check:", error);
        showRoomMessage(error.message, "error");
    }
}

function showRoomMessage(message, type = "info") {
    $("room-message").textContent = message;
    $("room-message").className = `status-message ${type}`;
}

function showChatMessage(message, type = "info") {
    $("chat-message").textContent = message;
    $("chat-message").className = `status-message ${type}`;
}

// =====================================================
// CRYPTOGRAPHY
// =====================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const HKDF_SALT = encoder.encode("VICI-CRYPT-ROOM-V1");
const HKDF_INFO = encoder.encode("room-encryption");

function bytesToHex(bytes) {
    return Array.from(bytes)
        .map(byte => byte.toString(16).padStart(2, "0"))
        .join("");
}

function hexToBytes(hex) {
    if (!/^[0-9a-f]{32}$/i.test(hex)) {
        throw new Error("Invalid room code. Expected 32 hexadecimal characters.");
    }

    const bytes = new Uint8Array(hex.length / 2);

    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
    }

    return bytes;
}

function generateRoomCode() {
    const randomBytes = crypto.getRandomValues(
        new Uint8Array(16)
    );

    return bytesToHex(randomBytes);
}

async function hashRoomCode(roomCode) {
    const digest = await crypto.subtle.digest(
        "SHA-256",
        encoder.encode(roomCode)
    );

    return bytesToHex(new Uint8Array(digest));
}

async function deriveRoomKey(roomCode) {
    const roomBytes = hexToBytes(roomCode);

    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        roomBytes,
        "HKDF",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt: HKDF_SALT,
            info: HKDF_INFO
        },
        keyMaterial,
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );
}

async function encryptText(plainText) {
    if (!currentRoomKey) {
        throw new Error("No active room encryption key.");
    }

    const iv = crypto.getRandomValues(
        new Uint8Array(12)
    );

    const encrypted = await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv
        },
        currentRoomKey,
        encoder.encode(plainText)
    );

    return JSON.stringify({
        iv: Array.from(iv),
        ciphertext: Array.from(new Uint8Array(encrypted))
    });
}

function parsePayload(payload) {
    const parsed =
        typeof payload === "string"
            ? JSON.parse(payload)
            : payload;

    if (
        !parsed ||
        !Array.isArray(parsed.iv) ||
        !Array.isArray(parsed.ciphertext)
    ) {
        throw new Error("Invalid encrypted payload format.");
    }

    if (
        parsed.iv.length !== 12 ||
        parsed.ciphertext.length < 16 ||
        parsed.iv.some(v => !Number.isInteger(v) || v < 0 || v > 255) ||
        parsed.ciphertext.some(v => !Number.isInteger(v) || v < 0 || v > 255)
    ) {
        throw new Error("Invalid encrypted payload data.");
    }

    return parsed;
}

async function decryptText(payload) {
    if (!currentRoomKey) {
        throw new Error("Room encryption key is unavailable.");
    }

    const parsed = parsePayload(payload);

    const decrypted = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: new Uint8Array(parsed.iv)
        },
        currentRoomKey,
        new Uint8Array(parsed.ciphertext)
    );

    return decoder.decode(decrypted);
}

// =====================================================
// USERNAME ENCRYPTION
// =====================================================

async function encryptUsername(username, roomKey) {
    const previousKey = currentRoomKey;
    currentRoomKey = roomKey;

    try {
        return await encryptText(username);
    } finally {
        currentRoomKey = previousKey;
    }
}

// =====================================================
// CREATE ROOM
// =====================================================

$("create-form").addEventListener("submit", async (event) => {
    event.preventDefault();

    const username = $("username").value.trim();

    if (!username) {
        showRoomMessage("Enter a username.", "error");
        return;
    }

    $("create-button").disabled = true;
    $("create-button").textContent = "Creating room...";

    try {
        const roomCode = generateRoomCode();
        const roomCodeHash = await hashRoomCode(roomCode);
        const roomKey = await deriveRoomKey(roomCode);

        const encryptedUsername =
            await encryptUsername(username, roomKey);

        const { data, error } = await supabaseClient.rpc(
            "create_chat_room",
            {
                p_room_code_hash: roomCodeHash,
                p_encrypted_username: encryptedUsername
            }
        );

        if (error) throw error;

        if (!data) {
            throw new Error("Room creation returned no room ID.");
        }

        await enterRoom(
            data,
            roomCode,
            roomKey,
            username,
            true
        );

    } catch (error) {
        console.error("Create room error:", error);
        showRoomMessage(error.message, "error");

    } finally {
        $("create-button").disabled = false;
        $("create-button").textContent = "Create private room";
    }
});

// =====================================================
// JOIN ROOM
// =====================================================

$("join-form").addEventListener("submit", async (event) => {
    event.preventDefault();

    const username = $("join-username").value.trim();
    const roomCode = $("room-code").value.trim().toLowerCase();

    if (!username) {
        showRoomMessage("Enter a username.", "error");
        return;
    }

    try {
        hexToBytes(roomCode);

    } catch (error) {
        showRoomMessage(
            "Enter a valid 32-character room code.",
            "error"
        );
        return;
    }

    $("join-button").disabled = true;
    $("join-button").textContent = "Joining room...";

    try {
        const roomCodeHash = await hashRoomCode(roomCode);
        const roomKey = await deriveRoomKey(roomCode);

        const encryptedUsername =
            await encryptUsername(username, roomKey);

        const { data, error } = await supabaseClient.rpc(
            "join_chat_room",
            {
                p_room_code_hash: roomCodeHash,
                p_encrypted_username: encryptedUsername
            }
        );

        if (error) throw error;

        if (!data) {
            throw new Error("Joining returned no room ID.");
        }

        await enterRoom(
            data,
            roomCode,
            roomKey,
            username,
            false
        );

    } catch (error) {
        console.error("Join room error:", error);
        showRoomMessage(error.message, "error");

    } finally {
        $("join-button").disabled = false;
        $("join-button").textContent = "Join private room";
    }
});

// =====================================================
// ENTER ROOM
// =====================================================

async function enterRoom(roomId, roomCode, roomKey, username, created) {
    currentRoomId = roomId;
    currentRoomCode = roomCode;
    currentRoomKey = roomKey;
    currentUsername = username;

    displayedMessageIds.clear();

    $("room-lobby").classList.add("hidden");
    $("chat-section").classList.remove("hidden");

    $("page-heading").textContent = "Private conversation";
    $("room-title").textContent = "Private Room";
    $("sidebar-room-name").textContent = "Private Room";
    $("sidebar-room-status").textContent = "Connected securely";

    if (created) {
        $("room-code-panel").classList.remove("hidden");
        $("room-code-display").textContent = roomCode;
    } else {
        $("room-code-panel").classList.add("hidden");
    }

    await loadMessages();
    await loadParticipants();

    if (messagePolling) clearInterval(messagePolling);
    if (participantPolling) clearInterval(participantPolling);

    messagePolling = setInterval(loadMessages, 4000);
    participantPolling = setInterval(loadParticipants, 6000);
}

// =====================================================
// SEND MESSAGE
// =====================================================

$("message-form").addEventListener("submit", async (event) => {
    event.preventDefault();

    const message = $("message-input").value.trim();

    if (!message || !currentRoomId || !currentRoomKey) {
        return;
    }

    $("send-button").disabled = true;

    try {
        const encryptedMessage = await encryptText(message);

        const { error } = await supabaseClient
            .from("encrypted_messages")
            .insert({
                room_id: currentRoomId,
                sender_id: currentUser.id,
                ciphertext: encryptedMessage
            });

        if (error) throw error;

        $("message-input").value = "";

        await loadMessages();

    } catch (error) {
        console.error("Send message error:", error);
        alert("Message could not be sent: " + error.message);

    } finally {
        $("send-button").disabled = false;
        $("message-input").focus();
    }
});

// =====================================================
// LOAD MESSAGES
// IMPORTANT: NEVER AUTOMATICALLY DECRYPT MESSAGES.
// =====================================================

async function loadMessages() {
    if (!currentRoomId) return;

    try {
        const { data, error } = await supabaseClient
            .from("encrypted_messages")
            .select("id, sender_id, ciphertext, created_at")
            .eq("room_id", currentRoomId)
            .order("created_at", { ascending: true })
            .limit(200);

        if (error) throw error;

        const messagesContainer = $("messages");

        if (!data || data.length === 0) {
            messagesContainer.innerHTML = `
                <div class="empty-messages">
                    <div class="empty-icon">◇</div>
                    <h3>No messages yet</h3>
                    <p>Your encrypted messages will appear here.</p>
                </div>
            `;
            return;
        }

        const newMessages = data.filter(
            row => !displayedMessageIds.has(row.id)
        );

        if (newMessages.length === 0) return;

        const empty = messagesContainer.querySelector(".empty-messages");

        if (empty) empty.remove();

        for (const row of newMessages) {
            renderEncryptedMessage(row);
            displayedMessageIds.add(row.id);
        }

        messagesContainer.scrollTop =
            messagesContainer.scrollHeight;

    } catch (error) {
        console.error("Load messages error:", error);
    }
}


function renderEncryptedMessage(row) {
    const container = $("messages");
    const isOwnMessage = row.sender_id === currentUser.id;

    const wrapper = document.createElement("div");
    wrapper.className = `message-item ${isOwnMessage ? "own-message" : ""}`;

    // Message header
    const header = document.createElement("div");
    header.className = "message-meta";

    const sender = document.createElement("span");
    sender.textContent = isOwnMessage ? "You" : "Room participant";

    const time = document.createElement("span");
    time.textContent = new Date(row.created_at).toLocaleTimeString(
        [],
        { hour: "2-digit", minute: "2-digit" }
    );

    header.append(sender, time);

    // Encrypted payload label and copy button
    const payloadHeader = document.createElement("div");
    payloadHeader.className = "payload-header";

    const encryptedLabel = document.createElement("div");
    encryptedLabel.className = "encrypted-label";
    encryptedLabel.textContent = "ENCRYPTED PAYLOAD";

    const copyButton = document.createElement("button");
    copyButton.className = "message-copy-button";
    copyButton.type = "button";
    copyButton.textContent = "Copy";

    // Encrypted JSON
    const payload = document.createElement("pre");
    payload.className = "encrypted-payload";

    try {
        const parsed = parsePayload(row.ciphertext);
        payload.textContent = JSON.stringify(parsed);
    } catch {
        payload.textContent = String(row.ciphertext);
    }

    // Copy encrypted JSON to clipboard
    copyButton.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(payload.textContent);

            copyButton.textContent = "✓ Copied";
            copyButton.classList.add("copied");

            setTimeout(() => {
                copyButton.textContent = "Copy";
                copyButton.classList.remove("copied");
            }, 1800);

        } catch (error) {
            console.error("Copy failed:", error);
            copyButton.textContent = "Copy failed";

            setTimeout(() => {
                copyButton.textContent = "Copy";
            }, 1800);
        }
    });

    payloadHeader.append(encryptedLabel, copyButton);

    wrapper.append(header, payloadHeader, payload);
    container.appendChild(wrapper);
}

// =====================================================
// LOAD PARTICIPANTS
// =====================================================

async function loadParticipants() {
    if (!currentRoomId) return;

    try {
        const { data, error } = await supabaseClient
            .from("room_members")
            .select("user_id, encrypted_username")
            .eq("room_id", currentRoomId);

        if (error) throw error;

        const list = $("participants");
        list.replaceChildren();

        $("participant-count").textContent =
            data ? data.length : 0;

        for (const member of data || []) {
            let username = "Participant";

            try {
                username = await decryptText(
                    member.encrypted_username
                );
            } catch {
                username = "Encrypted username";
            }

            const item = document.createElement("div");
            item.className = "participant-item";

            const avatar = document.createElement("div");
            avatar.className = "participant-avatar";
            avatar.textContent = username.charAt(0).toUpperCase();

            const name = document.createElement("strong");
            name.textContent = username;

            const status = document.createElement("span");
            status.className = "participant-status";
            status.textContent =
                member.user_id === currentUser.id ? "You" : "Member";

            const details = document.createElement("div");
            details.className = "participant-details";
            details.append(name, status);

            item.append(avatar, details);
            list.appendChild(item);
        }

    } catch (error) {
        console.error("Participants error:", error);
    }
}

// =====================================================
// MANUAL DECRYPTION
// =====================================================

$("decrypt-button").addEventListener("click", async () => {
    const input = $("decrypt-input").value.trim();
    const output = $("decrypt-output");

    if (!input) {
        output.textContent = "Paste an encrypted JSON payload first.";
        return;
    }

    if (!currentRoomKey) {
        output.textContent = "Join a room before decrypting.";
        return;
    }

    try {
        const plaintext = await decryptText(input);

        output.textContent = plaintext;
        output.classList.add("decrypted");

    } catch (error) {
        console.error("Manual decryption error:", error);

        output.textContent =
            "Decryption failed. Check the payload and make sure it belongs to this room.";

        output.classList.remove("decrypted");
    }
});

// =====================================================
// COPY ROOM CODE
// =====================================================

$("copy-room-code").addEventListener("click", async () => {
    try {
        await navigator.clipboard.writeText(currentRoomCode);

        $("copy-room-code").textContent = "Copied!";

        setTimeout(() => {
            $("copy-room-code").textContent = "Copy code";
        }, 1800);

    } catch (error) {
        console.error("Copy error:", error);
        alert("Could not copy the room code.");
    }
});

// =====================================================
// LEAVE ROOM
// =====================================================

function leaveRoom() {
    if (messagePolling) clearInterval(messagePolling);
    if (participantPolling) clearInterval(participantPolling);

    messagePolling = null;
    participantPolling = null;

    currentRoomId = null;
    currentRoomCode = null;
    currentRoomKey = null;
    currentUsername = null;

    displayedMessageIds.clear();

    $("messages").replaceChildren();
    $("participants").replaceChildren();

    $("participant-count").textContent = "0";

    $("room-code-panel").classList.add("hidden");
    $("chat-section").classList.add("hidden");
    $("room-lobby").classList.remove("hidden");

    $("sidebar-room-name").textContent = "No active room";
    $("sidebar-room-status").textContent = "Not connected";

    $("page-heading").textContent = "Your workspace";
}

$("leave-button").addEventListener("click", leaveRoom);

$("home-button").addEventListener("click", () => {
    if (currentRoomId) leaveRoom();
});

// =====================================================
// LOGOUT
// =====================================================

$("logout-button").addEventListener("click", async () => {
    if (messagePolling) clearInterval(messagePolling);
    if (participantPolling) clearInterval(participantPolling);

    try {
        const { error } = await supabaseClient.auth.signOut();

        if (error) throw error;

        window.location.replace("/login");

    } catch (error) {
        console.error("Logout error:", error);
        alert("Unable to sign out: " + error.message);
    }
});

// =====================================================
// START APPLICATION
// =====================================================

initializeChat();