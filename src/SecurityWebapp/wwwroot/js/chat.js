(() => {
  const statusEl = document.getElementById("status");
  const messagesList = document.getElementById("messagesList");
  const messageInput = document.getElementById("messageInput");
  const sendButton = document.getElementById("sendButton");
  const root = document.querySelector("[data-chat-hub]");

  if (!statusEl || !messagesList || !messageInput || !sendButton || !root || typeof signalR === "undefined") {
    return;
  }

  const hubUrl = root.getAttribute("data-chat-hub") || "/hubs/notifications";

  const connection = new signalR.HubConnectionBuilder()
    .withUrl(hubUrl)
    .withAutomaticReconnect()
    .build();

  connection.on("ReceiveMessage", (user, message, sentAt) => {
    const li = document.createElement("li");
    const time = new Date(sentAt).toLocaleTimeString();
    li.textContent = `[${time}] ${user}: ${message}`;
    messagesList.appendChild(li);
  });

  const start = async () => {
    try {
      await connection.start();
      statusEl.textContent = "Connected";
    } catch {
      statusEl.textContent = "Disconnected, retrying...";
      setTimeout(start, 2000);
    }
  };

  connection.onreconnecting(() => {
    statusEl.textContent = "Reconnecting...";
  });
  connection.onreconnected(() => {
    statusEl.textContent = "Connected";
  });
  connection.onclose(() => {
    statusEl.textContent = "Disconnected";
  });

  sendButton.addEventListener("click", async () => {
    const message = messageInput.value.trim();
    if (!message) {
      return;
    }
    try {
      await connection.invoke("SendMessage", message);
      messageInput.value = "";
      messageInput.focus();
    } catch {
      statusEl.textContent = "Failed to send message.";
    }
  });

  start();
})();
