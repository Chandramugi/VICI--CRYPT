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
let processedReactionIds = new Set();
let messageStore = new Map();
let reactionEventsByTarget = new Map();
let participantNames = new Map();
let decryptedMessages = new Map();
let payloadToMessageId = new Map();

let selectedMessageId = null;
let replyingTo = null;
let openReactionPickerEl = null;
let emojiPickerTarget = "composer";

const QUICK_REACTIONS = ["👍", "❤️", "😂", "😮", "😢", "🙏", "🔥", "👏"];

const EMOJI_CATEGORIES = {
    "Smileys": [
        "😀", "😃", "😄", "😁", "😆", "😅", "😂", "🤣",
        "😊", "😇", "🙂", "😉", "😍", "🥰", "😘", "😋",
        "😎", "🤩", "🥳", "😏", "🤔", "🤨", "😐", "😶",
        "🙄", "😬", "😌", "😔", "😪", "😴", "😷", "🤒",
        "🤯", "😳", "🥺", "😢", "😭", "😤", "😡", "🤬"
    ],
    "Gestures": [
        "👍", "👎", "👌", "✌️", "🤞", "🤟", "🤘", "🤙",
        "👋", "🤚", "🖐️", "✋", "👏", "🙌", "🫶", "🤝",
        "🙏", "💪", "👀", "🧠", "🫡", "🫣", "🤫"
    ],
    "Hearts": [
        "❤️", "🧡", "💛", "💚", "💙", "💜", "🖤", "🤍",
        "💖", "💗", "💓", "💞", "💕", "💘", "💝", "❤️‍🔥",
        "💔", "✨", "⭐", "🌟", "💫", "🔥", "💥", "🎉"
    ],
    "Objects": [
        "🔒", "🔐", "🔑", "🛡️", "💬", "📩", "📌", "📍",
        "🕒", "☕", "🍕", "🎵", "🎧", "💻", "📱", "🚀",
        "✅", "❌", "⚠️", "💯", "🏆", "🎁", "🎈", "🌈"
    ]
};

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

function safeParseJson(value) {
    if (typeof value !== "string") return value;
    return JSON.parse(value);
}

function getSenderLabel(senderId) {
    if (currentUser && senderId === currentUser.id) {
        return currentUsername ? `${currentUsername} (You)` : "You";
    }

    return participantNames.get(senderId) || "Room participant";
}

function getOpenedStorageKey() {
    if (!currentUser || !currentRoomId) return null;
    return `vici_opened_${currentUser.id}_${currentRoomId}`;
}

function loadDecryptedHistory() {
    decryptedMessages.clear();
    const key = getOpenedStorageKey();
    if (!key) return;

    try {
        const raw = localStorage.getItem(key);
        if (!raw) return;

        const saved = JSON.parse(raw);
        if (saved && typeof saved === "object") {
            for (const [msgId, plaintext] of Object.entries(saved)) {
                if (typeof plaintext === "string") {
                    decryptedMessages.set(msgId, plaintext);
                }
            }
        }
    } catch (error) {
        console.error("Load decrypted history error:", error);
    }
}

function saveDecryptedHistory() {
    const key = getOpenedStorageKey();
    if (!key) return;

    try {
        const obj = Object.fromEntries(decryptedMessages.entries());
        localStorage.setItem(key, JSON.stringify(obj));
    } catch (error) {
        console.error("Save decrypted history error:", error);
    }
}

function clearUserDecryptedStorage() {
    if (!currentUser) return;
    const prefix = `vici_opened_${currentUser.id}_`;

    try {
        for (let i = localStorage.length - 1; i >= 0; i--) {
            const k = localStorage.key(i);
            if (k && k.startsWith(prefix)) {
                localStorage.removeItem(k);
            }
        }
    } catch (error) {
        console.error("Clear decrypted storage error:", error);
    }
}

function formatMessageTime(timestamp) {
    return new Date(timestamp).toLocaleTimeString(
        [],
        { hour: "2-digit", minute: "2-digit" }
    );
}

function formatCipherPreview(payloadText) {
    if (!payloadText) return "Encrypted message";
    return payloadText.length > 48
        ? `${payloadText.slice(0, 48)}...`
        : payloadText;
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
    processedReactionIds.clear();
    messageStore.clear();
    reactionEventsByTarget.clear();
    participantNames.clear();
    payloadToMessageId.clear();
    loadDecryptedHistory();
    clearSelection();
    clearReply();
    closeEmojiPicker();
    closeReactionPicker();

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

    await loadParticipants();
    await loadMessages();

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
        const encryptedPayload = JSON.parse(await encryptText(message));

        if (replyingTo && replyingTo.id) {
            encryptedPayload.reply_to = replyingTo.id;
        }

        const { error } = await supabaseClient
            .from("encrypted_messages")
            .insert({
                room_id: currentRoomId,
                sender_id: currentUser.id,
                ciphertext: JSON.stringify(encryptedPayload)
            });

        if (error) throw error;

        $("message-input").value = "";
        clearReply();
        clearSelection();
        closeEmojiPicker();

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
            .limit(500);

        if (error) throw error;

        const messagesContainer = $("messages");
        const regularRows = [];
        const reactionRows = [];

        for (const row of data || []) {
            let parsedEnvelope = null;

            try {
                parsedEnvelope = safeParseJson(row.ciphertext);
            } catch {
                parsedEnvelope = null;
            }

            if (parsedEnvelope && parsedEnvelope.kind === "reaction") {
                reactionRows.push({ row, parsedEnvelope });
            } else {
                regularRows.push({ row, parsedEnvelope });
            }
        }

        if (regularRows.length === 0) {
            if (!messagesContainer.querySelector(".empty-messages")) {
                messagesContainer.innerHTML = `
                    <div class="empty-messages">
                        <div class="empty-icon">◇</div>
                        <h3>No messages yet</h3>
                        <p>Your encrypted messages will appear here.</p>
                    </div>
                `;
            }
            return;
        }

        const newMessages = regularRows.filter(
            ({ row }) => !displayedMessageIds.has(row.id)
        );

        if (newMessages.length > 0) {
            const empty = messagesContainer.querySelector(".empty-messages");
            if (empty) empty.remove();

            for (const { row, parsedEnvelope } of newMessages) {
                renderEncryptedMessage(row, parsedEnvelope);
                displayedMessageIds.add(row.id);
            }

            messagesContainer.scrollTop =
                messagesContainer.scrollHeight;
        }

        const affectedTargets = new Set();

        for (const { row, parsedEnvelope } of reactionRows) {
            if (processedReactionIds.has(row.id)) continue;
            processedReactionIds.add(row.id);

            const targetId = await applyReactionRow(row, parsedEnvelope);
            if (targetId) {
                affectedTargets.add(targetId);
            }
        }

        for (const targetId of affectedTargets) {
            renderMessageReactions(targetId);
        }

    } catch (error) {
        console.error("Load messages error:", error);
    }
}

async function applyReactionRow(row, parsedEnvelope) {
    try {
        const decrypted = await decryptText(parsedEnvelope);
        const reactionData = JSON.parse(decrypted);
        const targetId = reactionData.target_id || parsedEnvelope.target_id;
        const emoji = reactionData.emoji;
        const action = reactionData.action || "set";

        if (!targetId) return null;

        if (!reactionEventsByTarget.has(targetId)) {
            reactionEventsByTarget.set(targetId, new Map());
        }

        const userMap = reactionEventsByTarget.get(targetId);

        if (action === "remove") {
            userMap.delete(row.sender_id);
        } else if (emoji) {
            userMap.set(row.sender_id, emoji);
        }

        return targetId;

    } catch (error) {
        console.error("Reaction parse error:", error);
        return null;
    }
}

function getAggregatedReactions(targetId) {
    const userMap = reactionEventsByTarget.get(targetId);
    const counts = new Map();

    if (!userMap) return counts;

    for (const [senderId, emoji] of userMap.entries()) {
        if (!counts.has(emoji)) {
            counts.set(emoji, { count: 0, reactedByMe: false });
        }

        const entry = counts.get(emoji);
        entry.count += 1;

        if (currentUser && senderId === currentUser.id) {
            entry.reactedByMe = true;
        }
    }

    return counts;
}

async function toggleReaction(targetId, emoji) {
    if (!currentRoomId || !currentRoomKey || !targetId || !emoji) return;

    closeReactionPicker();
    closeEmojiPicker();

    const userMap = reactionEventsByTarget.get(targetId);
    const existingEmoji = userMap ? userMap.get(currentUser.id) : null;
    const action = existingEmoji === emoji ? "remove" : "set";

    try {
        const encryptedReaction = JSON.parse(
            await encryptText(
                JSON.stringify({
                    type: "reaction",
                    target_id: targetId,
                    emoji,
                    action
                })
            )
        );

        encryptedReaction.kind = "reaction";
        encryptedReaction.target_id = targetId;

        const { error } = await supabaseClient
            .from("encrypted_messages")
            .insert({
                room_id: currentRoomId,
                sender_id: currentUser.id,
                ciphertext: JSON.stringify(encryptedReaction)
            });

        if (error) throw error;

        if (!reactionEventsByTarget.has(targetId)) {
            reactionEventsByTarget.set(targetId, new Map());
        }

        if (action === "remove") {
            reactionEventsByTarget.get(targetId).delete(currentUser.id);
        } else {
            reactionEventsByTarget.get(targetId).set(currentUser.id, emoji);
        }

        renderMessageReactions(targetId);
        await loadMessages();

    } catch (error) {
        console.error("Reaction error:", error);
        alert("Could not send reaction: " + error.message);
    }
}

function renderMessageReactions(targetId) {
    const entry = messageStore.get(targetId);
    if (!entry || !entry.reactionsEl) return;

    const counts = getAggregatedReactions(targetId);
    entry.reactionsEl.replaceChildren();

    for (const [emoji, info] of counts.entries()) {
        const pill = document.createElement("button");
        pill.type = "button";
        pill.className = `reaction-pill ${info.reactedByMe ? "active" : ""}`;
        pill.title = info.reactedByMe
            ? "Click to remove reaction"
            : "Click to react";

        const emojiSpan = document.createTextNode(emoji);
        const countSpan = document.createElement("span");
        countSpan.textContent = String(info.count);

        pill.append(emojiSpan, countSpan);

        pill.addEventListener("click", (event) => {
            event.stopPropagation();
            toggleReaction(targetId, emoji);
        });

        entry.reactionsEl.appendChild(pill);
    }
}

function selectMessage(messageId) {
    if (selectedMessageId === messageId) {
        clearSelection();
        return;
    }

    clearSelection();

    const entry = messageStore.get(messageId);
    if (!entry) return;

    selectedMessageId = messageId;
    entry.element.classList.add("selected");

    $("selection-label").textContent =
        `Selected: ${entry.senderLabel} · ${entry.timeLabel}`;
    $("selection-bar").classList.remove("hidden");
}

function clearSelection() {
    if (selectedMessageId && messageStore.has(selectedMessageId)) {
        messageStore.get(selectedMessageId).element.classList.remove("selected");
    }

    selectedMessageId = null;
    $("selection-bar").classList.add("hidden");
}

function startReplyToMessage(messageId) {
    const entry = messageStore.get(messageId);
    if (!entry) return;

    replyingTo = {
        id: entry.row.id,
        senderLabel: entry.senderLabel,
        timeLabel: entry.timeLabel,
        payloadText: entry.payloadText
    };

    $("reply-preview-sender").textContent =
        `Replying to ${entry.senderLabel} · ${entry.timeLabel}`;
    $("reply-preview-snippet").textContent =
        formatCipherPreview(entry.payloadText);

    $("reply-preview").classList.remove("hidden");
    clearSelection();
    $("message-input").focus();
}

function clearReply() {
    replyingTo = null;
    $("reply-preview").classList.add("hidden");
    $("reply-preview-sender").textContent = "Replying to message";
    $("reply-preview-snippet").textContent = "";
}

function jumpToMessage(messageId) {
    const entry = messageStore.get(messageId);
    if (!entry || !entry.element) return;

    entry.element.scrollIntoView({
        behavior: "smooth",
        block: "center"
    });

    entry.element.classList.remove("jump-highlight");
    void entry.element.offsetWidth;
    entry.element.classList.add("jump-highlight");
}

function closeReactionPicker() {
    if (openReactionPickerEl) {
        openReactionPickerEl.remove();
        openReactionPickerEl = null;
    }
}

function openReactionPicker(messageId, anchorWrapper) {
    const wasSame =
        openReactionPickerEl &&
        openReactionPickerEl.dataset.targetId === messageId;

    closeReactionPicker();
    if (wasSame) return;

    const picker = document.createElement("div");
    picker.className = "reaction-picker";
    picker.dataset.targetId = messageId;

    picker.addEventListener("click", (event) => {
        event.stopPropagation();
    });

    for (const emoji of QUICK_REACTIONS) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "reaction-picker-btn";
        btn.textContent = emoji;
        btn.title = `React with ${emoji}`;

        btn.addEventListener("click", () => {
            toggleReaction(messageId, emoji);
        });

        picker.appendChild(btn);
    }

    const moreBtn = document.createElement("button");
    moreBtn.type = "button";
    moreBtn.className = "reaction-picker-btn reaction-picker-more";
    moreBtn.textContent = "+";
    moreBtn.title = "More emojis";

    moreBtn.addEventListener("click", () => {
        closeReactionPicker();
        openEmojiPicker({ type: "reaction", targetId: messageId });
    });

    picker.appendChild(moreBtn);

    anchorWrapper.appendChild(picker);
    openReactionPickerEl = picker;
}

function refreshMessageSenderLabels() {
    for (const entry of messageStore.values()) {
        const updatedLabel = getSenderLabel(entry.row.sender_id);
        entry.senderLabel = updatedLabel;
        if (entry.senderEl) {
            entry.senderEl.textContent = updatedLabel;
        }
    }

    for (const entry of messageStore.values()) {
        if (!entry.replyToId || !entry.quoteTitleEl) continue;
        const parentEntry = messageStore.get(entry.replyToId);
        if (parentEntry) {
            entry.quoteTitleEl.textContent =
                `↩ ${parentEntry.senderLabel} · ${parentEntry.timeLabel}`;
        }
    }

    if (selectedMessageId && messageStore.has(selectedMessageId)) {
        const selected = messageStore.get(selectedMessageId);
        $("selection-label").textContent =
            `Selected: ${selected.senderLabel} · ${selected.timeLabel}`;
    }
}

function markMessageAsOpened(messageId, plaintext, persist = true) {
    if (!messageId) return;

    decryptedMessages.set(messageId, plaintext);
    if (persist) {
        saveDecryptedHistory();
    }

    const entry = messageStore.get(messageId);
    if (!entry) return;

    if (entry.statusBadgeEl) {
        entry.statusBadgeEl.textContent = "✓ Opened";
        entry.statusBadgeEl.classList.remove("unread");
        entry.statusBadgeEl.classList.add("opened");
    }

    if (entry.decryptedBodyEl && entry.decryptedBoxEl) {
        entry.decryptedBodyEl.textContent = plaintext;
        entry.decryptedBodyEl.classList.add("hidden");
        if (entry.toggleDecryptedBtnEl) {
            entry.toggleDecryptedBtnEl.textContent = "Show message";
        }
        entry.decryptedBoxEl.classList.remove("hidden");
    }
}

function renderEncryptedMessage(row, parsedEnvelope = null) {
    const container = $("messages");
    const isOwnMessage = row.sender_id === currentUser.id;
    const senderLabel = getSenderLabel(row.sender_id);
    const timeLabel = formatMessageTime(row.created_at);

    const wrapper = document.createElement("div");
    wrapper.className = `message-item ${isOwnMessage ? "own-message" : ""}`;
    wrapper.dataset.messageId = row.id;

    // Message header
    const header = document.createElement("div");
    header.className = "message-meta";

    const sender = document.createElement("span");
    sender.textContent = senderLabel;

    const metaRight = document.createElement("div");
    metaRight.className = "message-meta-right";

    const statusBadge = document.createElement("span");
    statusBadge.className = "read-status-badge unread";
    statusBadge.textContent = "Unread";

    const time = document.createElement("span");
    time.textContent = timeLabel;

    metaRight.append(statusBadge, time);
    header.append(sender, metaRight);

    // Optional WhatsApp-style reply quote
    let quoteEl = null;
    let quoteTitle = null;
    let quoteBody = null;
    const replyToId = parsedEnvelope && parsedEnvelope.reply_to;

    if (replyToId) {
        const parentEntry = messageStore.get(replyToId);

        quoteEl = document.createElement("div");
        quoteEl.className = "reply-quote";
        quoteEl.title = "Jump to replied message";

        quoteTitle = document.createElement("strong");
        quoteTitle.textContent = parentEntry
            ? `↩ ${parentEntry.senderLabel} · ${parentEntry.timeLabel}`
            : "↩ Replied message";

        quoteBody = document.createElement("span");
        quoteBody.textContent = parentEntry
            ? formatCipherPreview(parentEntry.payloadText)
            : `Message ${String(replyToId).slice(0, 8)}...`;

        quoteEl.append(quoteTitle, quoteBody);

        quoteEl.addEventListener("click", (event) => {
            event.stopPropagation();
            jumpToMessage(replyToId);
        });
    }

    // Encrypted payload label and action buttons
    const payloadHeader = document.createElement("div");
    payloadHeader.className = "payload-header";

    const encryptedLabel = document.createElement("div");
    encryptedLabel.className = "encrypted-label";
    encryptedLabel.textContent = "ENCRYPTED PAYLOAD";

    const actions = document.createElement("div");
    actions.className = "message-actions";

    const replyButton = document.createElement("button");
    replyButton.className = "message-action-btn";
    replyButton.type = "button";
    replyButton.textContent = "↩ Reply";

    const reactButton = document.createElement("button");
    reactButton.className = "message-action-btn";
    reactButton.type = "button";
    reactButton.textContent = "☺";
    reactButton.title = "React";

    const copyButton = document.createElement("button");
    copyButton.className = "message-copy-button";
    copyButton.type = "button";
    copyButton.textContent = "Copy";

    // Encrypted JSON (keep iv + ciphertext clean for manual decryption)
    const payload = document.createElement("pre");
    payload.className = "encrypted-payload";

    let payloadText = "";

    try {
        const parsed = parsePayload(parsedEnvelope || row.ciphertext);
        payloadText = JSON.stringify({
            iv: parsed.iv,
            ciphertext: parsed.ciphertext
        });
    } catch {
        payloadText = String(row.ciphertext);
    }

    payload.textContent = payloadText;
    payloadToMessageId.set(payloadText, row.id);

    const decryptedBox = document.createElement("div");
    decryptedBox.className = "decrypted-inline hidden";

    const decryptedHeader = document.createElement("div");
    decryptedHeader.className = "decrypted-inline-header";

    const decryptedLabel = document.createElement("div");
    decryptedLabel.className = "decrypted-inline-label";
    decryptedLabel.textContent = "✓ OPENED";

    const toggleDecryptedBtn = document.createElement("button");
    toggleDecryptedBtn.type = "button";
    toggleDecryptedBtn.className = "toggle-decrypted-btn";
    toggleDecryptedBtn.textContent = "Show message";

    const decryptedBody = document.createElement("div");
    decryptedBody.className = "decrypted-inline-text hidden";

    toggleDecryptedBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        const isHidden = decryptedBody.classList.toggle("hidden");
        toggleDecryptedBtn.textContent = isHidden
            ? "Show message"
            : "Hide message";
    });

    decryptedHeader.append(decryptedLabel, toggleDecryptedBtn);
    decryptedBox.append(decryptedHeader, decryptedBody);

    replyButton.addEventListener("click", (event) => {
        event.stopPropagation();
        startReplyToMessage(row.id);
    });

    reactButton.addEventListener("click", (event) => {
        event.stopPropagation();
        openReactionPicker(row.id, wrapper);
    });

    // Copy encrypted JSON to clipboard
    copyButton.addEventListener("click", async (event) => {
        event.stopPropagation();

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

    actions.append(replyButton, reactButton, copyButton);
    payloadHeader.append(encryptedLabel, actions);

    const reactionsEl = document.createElement("div");
    reactionsEl.className = "message-reactions";

    wrapper.addEventListener("click", () => {
        const selection = window.getSelection();
        if (selection && selection.toString().length > 0) {
            return;
        }
        selectMessage(row.id);
    });

    if (quoteEl) {
        wrapper.append(
            header,
            quoteEl,
            payloadHeader,
            payload,
            decryptedBox,
            reactionsEl
        );
    } else {
        wrapper.append(
            header,
            payloadHeader,
            payload,
            decryptedBox,
            reactionsEl
        );
    }

    container.appendChild(wrapper);

    messageStore.set(row.id, {
        row,
        senderLabel,
        timeLabel,
        payloadText,
        replyToId,
        element: wrapper,
        senderEl: sender,
        statusBadgeEl: statusBadge,
        decryptedBoxEl: decryptedBox,
        decryptedBodyEl: decryptedBody,
        toggleDecryptedBtnEl: toggleDecryptedBtn,
        quoteTitleEl: quoteTitle,
        quoteBodyEl: quoteBody,
        reactionsEl
    });

    if (decryptedMessages.has(row.id)) {
        markMessageAsOpened(row.id, decryptedMessages.get(row.id), false);
    }

    renderMessageReactions(row.id);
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

            if (member.user_id && username !== "Encrypted username") {
                participantNames.set(member.user_id, username);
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

        refreshMessageSenderLabels();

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

        try {
            const parsed = parsePayload(input);
            const canonicalKey = JSON.stringify({
                iv: parsed.iv,
                ciphertext: parsed.ciphertext
            });
            const matchedId = payloadToMessageId.get(canonicalKey);
            if (matchedId) {
                markMessageAsOpened(matchedId, plaintext);
            }
        } catch {
            // Ignore payload matching errors when decryption succeeded
        }

    } catch (error) {
        console.error("Manual decryption error:", error);

        output.textContent =
            "Decryption failed. Check the payload and make sure it belongs to this room.";

        output.classList.remove("decrypted");
    }
});

$("clear-decrypt-button").addEventListener("click", () => {
    $("decrypt-input").value = "";
    $("decrypt-output").textContent = "Decrypted text will appear here.";
    $("decrypt-output").classList.remove("decrypted");
    $("decrypt-input").focus();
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
    processedReactionIds.clear();
    messageStore.clear();
    reactionEventsByTarget.clear();
    participantNames.clear();
    decryptedMessages.clear();
    payloadToMessageId.clear();
    clearSelection();
    clearReply();
    closeEmojiPicker();
    closeReactionPicker();
    $("decrypt-input").value = "";
    $("decrypt-output").textContent = "Decrypted text will appear here.";
    $("decrypt-output").classList.remove("decrypted");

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
        clearUserDecryptedStorage();
        const { error } = await supabaseClient.auth.signOut();

        if (error) throw error;

        window.location.replace("/login");

    } catch (error) {
        console.error("Logout error:", error);
        alert("Unable to sign out: " + error.message);
    }
});

// =====================================================
// EMOJI PICKER & SELECTION BAR CONTROLS
// =====================================================

function insertEmojiAtCursor(textarea, emoji) {
    const start = textarea.selectionStart ?? textarea.value.length;
    const end = textarea.selectionEnd ?? textarea.value.length;
    const before = textarea.value.slice(0, start);
    const after = textarea.value.slice(end);

    textarea.value = before + emoji + after;
    const newPos = start + emoji.length;
    textarea.focus();
    textarea.setSelectionRange(newPos, newPos);
}

function renderEmojiCategory(categoryName) {
    const tabs = $("emoji-tabs");
    const grid = $("emoji-grid");

    for (const btn of tabs.querySelectorAll(".emoji-tab-btn")) {
        btn.classList.toggle("active", btn.dataset.category === categoryName);
    }

    grid.replaceChildren();

    for (const emoji of EMOJI_CATEGORIES[categoryName] || []) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "emoji-grid-btn";
        btn.textContent = emoji;

        btn.addEventListener("click", (event) => {
            event.stopPropagation();

            if (
                emojiPickerTarget &&
                typeof emojiPickerTarget === "object" &&
                emojiPickerTarget.type === "reaction"
            ) {
                const targetId = emojiPickerTarget.targetId;
                closeEmojiPicker();
                toggleReaction(targetId, emoji);
            } else {
                insertEmojiAtCursor($("message-input"), emoji);
            }
        });

        grid.appendChild(btn);
    }
}

function initEmojiPicker() {
    const tabs = $("emoji-tabs");
    const categoryNames = Object.keys(EMOJI_CATEGORIES);

    tabs.replaceChildren();

    for (const name of categoryNames) {
        const tabBtn = document.createElement("button");
        tabBtn.type = "button";
        tabBtn.className = "emoji-tab-btn";
        tabBtn.dataset.category = name;
        tabBtn.textContent = name;

        tabBtn.addEventListener("click", (event) => {
            event.stopPropagation();
            renderEmojiCategory(name);
        });

        tabs.appendChild(tabBtn);
    }

    renderEmojiCategory(categoryNames[0]);
}

function openEmojiPicker(target = "composer") {
    emojiPickerTarget = target;
    $("emoji-picker").classList.remove("hidden");
    $("emoji-toggle-button").classList.add("active");
}

function closeEmojiPicker() {
    emojiPickerTarget = "composer";
    $("emoji-picker").classList.add("hidden");
    $("emoji-toggle-button").classList.remove("active");
}

$("emoji-toggle-button").addEventListener("click", (event) => {
    event.stopPropagation();
    closeReactionPicker();

    const isOpen = !$("emoji-picker").classList.contains("hidden");
    if (isOpen && emojiPickerTarget === "composer") {
        closeEmojiPicker();
    } else {
        openEmojiPicker("composer");
    }
});

$("emoji-picker").addEventListener("click", (event) => {
    event.stopPropagation();
});

$("cancel-reply-button").addEventListener("click", clearReply);
$("clear-selection-button").addEventListener("click", clearSelection);

$("selected-reply-button").addEventListener("click", () => {
    if (selectedMessageId) {
        startReplyToMessage(selectedMessageId);
    }
});

$("selected-react-button").addEventListener("click", (event) => {
    event.stopPropagation();
    if (!selectedMessageId) return;

    const entry = messageStore.get(selectedMessageId);
    if (entry && entry.element) {
        openReactionPicker(selectedMessageId, entry.element);
    }
});

$("selected-copy-button").addEventListener("click", async () => {
    if (!selectedMessageId) return;

    const entry = messageStore.get(selectedMessageId);
    if (!entry) return;

    try {
        await navigator.clipboard.writeText(entry.payloadText);
        $("selected-copy-button").textContent = "✓ Copied";
        setTimeout(() => {
            $("selected-copy-button").textContent = "Copy";
        }, 1500);
    } catch (error) {
        console.error("Copy failed:", error);
    }
});

$("message-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        $("message-form").requestSubmit();
    }
});

document.addEventListener("click", () => {
    closeReactionPicker();
    closeEmojiPicker();
});

document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
        closeReactionPicker();
        closeEmojiPicker();
        clearSelection();
        clearReply();
    }
});

// =====================================================
// START APPLICATION
// =====================================================

initEmojiPicker();
initializeChat();