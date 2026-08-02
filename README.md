# 🛡️ AipalClub WA Auto-Kick & Anti-Link Moderator Bot

A lightweight WhatsApp Group Moderator bot built with **Baileys** and **Express**. It automatically detects links posted in WhatsApp groups, deletes the offending message, and kicks the sender from the group to keep your community clean and safe.

Features a clean, real-time Web Dashboard with WebSocket support for displaying the initial WhatsApp QR Code.

---

## ✨ Features

- **⚡ Zero-Latency Anti-Link Detection:** Scans incoming group messages via regex (`http://`, `https://`, `wa.me`, `chat.whatsapp.com`, `t.me`, etc.).
- **🗑️ Auto-Delete Message:** Automatically deletes link messages from group chats.
- **👢 Auto-Kick Sender:** Instantly removes users who send links from the WhatsApp group.
- **🌐 Real-Time Web Dashboard:** Built-in Web UI displaying connection status, bot info, and live QR code updates via WebSockets.
- **🛡️ Persistent Auth Storage:** Remembers session keys in `./session/` PVC to prevent repetitive QR re-scans upon restarts.
- **👥 Group Isolation:** Ignores private DMs and messages sent by the bot itself.

---

## 🚀 Quick Start (Local Development)

### 1. Prerequisites
- Node.js (v18 or higher)
- npm or pnpm

### 2. Installation
```bash
# Install dependencies
npm install
```

### 3. Running the App
```bash
# Start the server & bot
npm start
```

The Web Dashboard will be available at `http://localhost:3000`.

---

## 🐳 Docker Deployment

A `Dockerfile` is provided for containerized deployment (e.g. Docker, LXC, Kubernetes):

```bash
# Build Docker image
docker build -t aipalclub-autokick-bot-wa:latest .

# Run Docker container with volume mount for session persistence
docker run -d \
  --name wa-autokick-bot \
  -p 3000:3000 \
  -v $(pwd)/session:/app/session \
  aipalclub-autokick-bot-wa:latest
```

---

## ☸️ Kubernetes (K3s) Manifest Example

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: wa-autokick-bot
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: wa-autokick-bot
  template:
    metadata:
      labels:
        app: wa-autokick-bot
    spec:
      containers:
        - name: wa-autokick-bot
          image: aipalclub-autokick-bot-wa:latest
          ports:
            - containerPort: 3000
          volumeMounts:
            - name: session-storage
              mountPath: /app/session
      volumes:
        - name: session-storage
          persistentVolumeClaim:
            claimName: wa-autokick-session-pvc
```

---

## ⚠️ Important Note
To allow the bot to kick members and delete messages, **make sure to promote the WhatsApp bot number to ADMIN** in your target WhatsApp groups.

---

*Developed by Nouva for Gading & AipalClub.*
