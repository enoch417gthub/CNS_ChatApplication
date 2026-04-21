"""
SecureChat - AES Encrypted LAN Messaging Application
Designed for computers on the same VLAN/LAN network.
"""

import socket
import threading
import json
import time
import os
import sys
import hashlib
from datetime import datetime
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import secrets
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, scrolledtext
import struct

# ─── Constants ────────────────────────────────────────────────────────────────
PORT           = 55000          # default chat port
DISCOVERY_PORT = 55001          # UDP broadcast discovery port
BUFFER_SIZE    = 65536
BROADCAST_ADDR = "255.255.255.255"
HEARTBEAT_INTERVAL = 5          # seconds
PEER_TIMEOUT   = 15             # seconds before peer is marked offline

# ─── AES Encryption ───────────────────────────────────────────────────────────
class AESCipher:
    """AES-256-CBC encryption with PKCS7 padding."""

    def __init__(self, shared_key: str):
        # Derive a 256-bit key from the passphrase
        self.key = hashlib.sha256(shared_key.encode("utf-8")).digest()

    def encrypt(self, plaintext: str) -> bytes:
        """Encrypt plaintext, returns iv + ciphertext as bytes."""
        iv = secrets.token_bytes(16)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv), backend=default_backend())
        enc = cipher.encryptor()
        ciphertext = enc.update(padded) + enc.finalize()
        return iv + ciphertext

    def decrypt(self, data: bytes) -> str:
        """Decrypt bytes (iv + ciphertext) and return plaintext."""
        iv, ciphertext = data[:16], data[16:]
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv), backend=default_backend())
        dec = cipher.decryptor()
        padded = dec.update(ciphertext) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plaintext_bytes = unpadder.update(padded) + unpadder.finalize()
        return plaintext_bytes.decode("utf-8")


# ─── Packet Format ────────────────────────────────────────────────────────────
# 4 bytes: payload length (big-endian uint32)
# N bytes: AES-encrypted JSON payload
#
# JSON fields:
#   type    : "message" | "seen" | "typing" | "heartbeat" | "discovery"
#   id      : UUID (for messages)
#   sender  : username
#   text    : message body (messages only)
#   ts      : ISO timestamp
#   msg_id  : referenced message id (for "seen")

def make_packet(aes: AESCipher, payload: dict) -> bytes:
    raw = json.dumps(payload)
    enc = aes.encrypt(raw)
    header = struct.pack("!I", len(enc))
    return header + enc

def recv_packet(sock: socket.socket, aes: AESCipher) -> dict | None:
    """Read exactly one packet from sock; returns None on EOF/error."""
    try:
        header = _recv_exact(sock, 4)
        if not header:
            return None
        length = struct.unpack("!I", header)[0]
        data = _recv_exact(sock, length)
        if not data:
            return None
        raw = aes.decrypt(data)
        return json.loads(raw)
    except Exception:
        return None

def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except Exception:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


# ─── Peer Discovery (UDP broadcast) ───────────────────────────────────────────
class DiscoveryService:
    def __init__(self, username: str, on_peer_found):
        self.username = username
        self.on_peer_found = on_peer_found
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._broadcast_loop, daemon=True).start()
        threading.Thread(target=self._listen_loop, daemon=True).start()

    def stop(self):
        self._stop.set()

    def _broadcast_loop(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        msg = json.dumps({"username": self.username,
                          "port": PORT,
                          "host": socket.gethostname()}).encode()
        while not self._stop.is_set():
            try:
                s.sendto(msg, (BROADCAST_ADDR, DISCOVERY_PORT))
            except Exception:
                pass
            time.sleep(HEARTBEAT_INTERVAL)
        s.close()

    def _listen_loop(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("", DISCOVERY_PORT))
        except Exception:
            return
        s.settimeout(1.0)
        my_addrs = self._my_ips()
        while not self._stop.is_set():
            try:
                data, addr = s.recvfrom(1024)
                ip = addr[0]
                if ip in my_addrs:
                    continue
                info = json.loads(data.decode())
                self.on_peer_found(ip, info["username"], info["port"])
            except socket.timeout:
                continue
            except Exception:
                continue
        s.close()

    @staticmethod
    def _my_ips():
        ips = set()
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None):
                ips.add(info[4][0])
        except Exception:
            pass
        ips.add("127.0.0.1")
        return ips


# ─── Chat Server (accepts inbound connections) ────────────────────────────────
class ChatServer:
    def __init__(self, aes: AESCipher, on_message, on_seen, on_typing):
        self.aes = aes
        self.on_message = on_message
        self.on_seen = on_seen
        self.on_typing = on_typing
        self._stop = threading.Event()
        self.server_sock = None

    def start(self, port=PORT):
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind(("", port))
        self.server_sock.listen(20)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def stop(self):
        self._stop.set()
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, addr = self.server_sock.accept()
            except Exception:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn, addr):
        while True:
            pkt = recv_packet(conn, self.aes)
            if pkt is None:
                break
            ptype = pkt.get("type")
            if ptype == "message":
                self.on_message(pkt, addr[0])
            elif ptype == "seen":
                self.on_seen(pkt)
            elif ptype == "typing":
                self.on_typing(pkt)
        conn.close()


# ─── Chat Client (outbound connections) ───────────────────────────────────────
class PeerConnection:
    def __init__(self, ip: str, port: int, aes: AESCipher, username: str):
        self.ip = ip
        self.port = port
        self.aes = aes
        self.username = username
        self._sock = None
        self._lock = threading.Lock()

    def _ensure_connected(self):
        if self._sock:
            return True
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((self.ip, self.port))
            s.settimeout(None)
            self._sock = s
            return True
        except Exception:
            self._sock = None
            return False

    def send(self, payload: dict) -> bool:
        with self._lock:
            for attempt in range(2):
                if not self._ensure_connected():
                    return False
                try:
                    pkt = make_packet(self.aes, payload)
                    self._sock.sendall(pkt)
                    return True
                except Exception:
                    self._sock = None
            return False

    def close(self):
        with self._lock:
            if self._sock:
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None


# ─── Message Store ────────────────────────────────────────────────────────────
class MessageStore:
    def __init__(self):
        self.messages: list[dict] = []   # list of message dicts

    def add(self, msg: dict):
        self.messages.append(msg)

    def mark_seen(self, msg_id: str, by: str):
        for m in self.messages:
            if m["id"] == msg_id:
                m.setdefault("seen_by", [])
                if by not in m["seen_by"]:
                    m["seen_by"].append(by)
                break

    def get_all(self):
        return list(self.messages)


# ─── GUI ──────────────────────────────────────────────────────────────────────
COLORS = {
    "bg":           "#0d1117",
    "sidebar":      "#161b22",
    "header":       "#21262d",
    "send_bubble":  "#238636",
    "recv_bubble":  "#21262d",
    "text_main":    "#c9d1d9",
    "text_muted":   "#8b949e",
    "accent":       "#58a6ff",
    "online":       "#3fb950",
    "offline":      "#484f58",
    "input_bg":     "#161b22",
    "border":       "#30363d",
    "seen_tick":    "#58a6ff",
}

class SecureChatApp(tk.Tk):
    def __init__(self, username: str, shared_key: str):
        super().__init__()
        self.username = username
        self.aes = AESCipher(shared_key)
        self.store = MessageStore()
        self.peers: dict[str, dict] = {}       # ip -> {username, port, conn, last_seen}
        self.current_peer_ip: str | None = None
        self.typing_timer = None

        self.title(f"SecureChat  •  {username}")
        self.geometry("900x620")
        self.configure(bg=COLORS["bg"])
        self.minsize(700, 480)

        self._build_ui()
        self._start_network()

    # ── UI Layout ──────────────────────────────────────────────────────────────
    def _build_ui(self):
        # Left sidebar: peer list
        self.sidebar = tk.Frame(self, bg=COLORS["sidebar"], width=220)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        tk.Label(self.sidebar, text="🔒  SecureChat",
                 bg=COLORS["sidebar"], fg=COLORS["accent"],
                 font=("Helvetica", 13, "bold"), pady=12).pack(fill="x")

        tk.Label(self.sidebar, text=f"You: {self.username}",
                 bg=COLORS["sidebar"], fg=COLORS["text_muted"],
                 font=("Helvetica", 9)).pack(fill="x", padx=10)

        sep = tk.Frame(self.sidebar, bg=COLORS["border"], height=1)
        sep.pack(fill="x", pady=8)

        tk.Label(self.sidebar, text="ONLINE PEERS",
                 bg=COLORS["sidebar"], fg=COLORS["text_muted"],
                 font=("Helvetica", 8, "bold"), anchor="w", padx=10).pack(fill="x")

        self.peer_frame = tk.Frame(self.sidebar, bg=COLORS["sidebar"])
        self.peer_frame.pack(fill="both", expand=True, pady=4)

        # Right: chat area
        right = tk.Frame(self, bg=COLORS["bg"])
        right.pack(side="left", fill="both", expand=True)

        # Header
        self.header = tk.Frame(right, bg=COLORS["header"], height=50)
        self.header.pack(fill="x")
        self.header.pack_propagate(False)
        self.header_label = tk.Label(self.header, text="← Select a peer to chat",
                                     bg=COLORS["header"], fg=COLORS["text_main"],
                                     font=("Helvetica", 12, "bold"), padx=14)
        self.header_label.pack(side="left", fill="y")
        self.status_dot = tk.Label(self.header, text="●", bg=COLORS["header"],
                                   fg=COLORS["offline"], font=("Helvetica", 14))
        self.status_dot.pack(side="left")
        self.typing_label = tk.Label(self.header, text="",
                                     bg=COLORS["header"], fg=COLORS["text_muted"],
                                     font=("Helvetica", 9, "italic"))
        self.typing_label.pack(side="left", padx=8)

        # Message canvas + scrollbar
        msg_frame = tk.Frame(right, bg=COLORS["bg"])
        msg_frame.pack(fill="both", expand=True, padx=0, pady=0)

        self.canvas = tk.Canvas(msg_frame, bg=COLORS["bg"],
                                highlightthickness=0, bd=0)
        scrollbar = tk.Scrollbar(msg_frame, orient="vertical",
                                 command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.msg_container = tk.Frame(self.canvas, bg=COLORS["bg"])
        self.canvas_window = self.canvas.create_window(
            (0, 0), window=self.msg_container, anchor="nw")
        self.msg_container.bind("<Configure>", self._on_msg_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)

        # Input bar
        input_bar = tk.Frame(right, bg=COLORS["header"], pady=8, padx=8)
        input_bar.pack(fill="x")

        self.msg_input = tk.Text(input_bar, height=2, bg=COLORS["input_bg"],
                                 fg=COLORS["text_main"], insertbackground=COLORS["text_main"],
                                 relief="flat", font=("Helvetica", 11),
                                 padx=8, pady=6, wrap="word",
                                 highlightthickness=1,
                                 highlightbackground=COLORS["border"])
        self.msg_input.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.msg_input.bind("<Return>", self._on_enter)
        self.msg_input.bind("<KeyRelease>", self._on_key_release)

        send_btn = tk.Button(input_bar, text="Send ➤",
                             bg=COLORS["send_bubble"], fg="white",
                             relief="flat", font=("Helvetica", 10, "bold"),
                             padx=12, pady=8, cursor="hand2",
                             command=self._send_message)
        send_btn.pack(side="right")

    def _on_msg_configure(self, event):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        self.canvas.itemconfig(self.canvas_window, width=event.width)

    # ── Peer list ──────────────────────────────────────────────────────────────
    def _refresh_peer_list(self):
        for w in self.peer_frame.winfo_children():
            w.destroy()
        if not self.peers:
            tk.Label(self.peer_frame, text="No peers found yet…",
                     bg=COLORS["sidebar"], fg=COLORS["text_muted"],
                     font=("Helvetica", 9), wraplength=190).pack(padx=10, pady=6)
            return
        for ip, info in self.peers.items():
            online = (time.time() - info.get("last_seen", 0)) < PEER_TIMEOUT
            dot_color = COLORS["online"] if online else COLORS["offline"]
            btn = tk.Button(self.peer_frame,
                            text=f"  ●  {info['username']}",
                            bg=COLORS["sidebar"] if ip != self.current_peer_ip else COLORS["header"],
                            fg=dot_color if online else COLORS["text_muted"],
                            relief="flat", anchor="w",
                            font=("Helvetica", 11),
                            cursor="hand2",
                            command=lambda i=ip: self._select_peer(i))
            btn.pack(fill="x", padx=4, pady=2)

    def _select_peer(self, ip: str):
        self.current_peer_ip = ip
        info = self.peers[ip]
        self.header_label.config(text=f"  {info['username']}")
        online = (time.time() - info.get("last_seen", 0)) < PEER_TIMEOUT
        self.status_dot.config(fg=COLORS["online"] if online else COLORS["offline"])
        self._refresh_peer_list()
        self._redraw_messages()

    # ── Message rendering ──────────────────────────────────────────────────────
    def _redraw_messages(self):
        for w in self.msg_container.winfo_children():
            w.destroy()

        if not self.current_peer_ip:
            return

        cur_name = self.peers.get(self.current_peer_ip, {}).get("username", "?")
        all_msgs = self.store.get_all()
        relevant = [m for m in all_msgs
                    if m.get("peer_ip") == self.current_peer_ip
                    or (m.get("sender") == self.username
                        and m.get("peer_ip") == self.current_peer_ip)
                    or (m.get("sender") == cur_name)]

        for msg in relevant:
            is_mine = (msg.get("sender") == self.username)
            self._render_bubble(msg, is_mine)

        self.after(50, self._scroll_to_bottom)

    def _render_bubble(self, msg: dict, is_mine: bool):
        row = tk.Frame(self.msg_container, bg=COLORS["bg"])
        row.pack(fill="x", padx=12, pady=3)

        bubble_color = COLORS["send_bubble"] if is_mine else COLORS["recv_bubble"]
        align = "e" if is_mine else "w"

        outer = tk.Frame(row, bg=COLORS["bg"])
        outer.pack(anchor=align)

        if not is_mine:
            tk.Label(outer, text=msg.get("sender", "?"),
                     bg=COLORS["bg"], fg=COLORS["accent"],
                     font=("Helvetica", 8, "bold")).pack(anchor="w", padx=4)

        bubble = tk.Frame(outer, bg=bubble_color,
                          padx=10, pady=6)
        bubble.pack(anchor=align)

        tk.Label(bubble, text=msg.get("text", ""),
                 bg=bubble_color, fg=COLORS["text_main"],
                 font=("Helvetica", 11), wraplength=380,
                 justify="left").pack(anchor="w")

        # timestamp + seen ticks
        ts_str = msg.get("ts", "")[:16].replace("T", " ")
        meta = ts_str
        if is_mine:
            seen_by = msg.get("seen_by", [])
            if seen_by:
                meta += "  ✓✓"
            else:
                meta += "  ✓"

        tk.Label(outer, text=meta,
                 bg=COLORS["bg"], fg=COLORS["text_muted"],
                 font=("Helvetica", 8)).pack(anchor=align, padx=4)

    def _scroll_to_bottom(self):
        self.canvas.update_idletasks()
        self.canvas.yview_moveto(1.0)

    # ── Sending ────────────────────────────────────────────────────────────────
    def _on_enter(self, event):
        if not event.state & 0x1:   # Shift not held → send
            self._send_message()
            return "break"

    def _on_key_release(self, event):
        if not self.current_peer_ip:
            return
        self._send_typing_notification()

    def _send_message(self):
        text = self.msg_input.get("1.0", "end-1c").strip()
        if not text or not self.current_peer_ip:
            return
        self.msg_input.delete("1.0", "end")

        msg_id = secrets.token_hex(8)
        ts = datetime.utcnow().isoformat()
        peer_info = self.peers[self.current_peer_ip]

        msg = {
            "type": "message",
            "id": msg_id,
            "sender": self.username,
            "text": text,
            "ts": ts,
            "peer_ip": self.current_peer_ip,
        }
        self.store.add(msg)

        payload = {k: v for k, v in msg.items() if k != "peer_ip"}
        conn = peer_info.get("conn")
        if conn:
            ok = conn.send(payload)
            if not ok:
                self._show_status("⚠ Message may not have been delivered")

        self._redraw_messages()

    def _send_typing_notification(self):
        if not self.current_peer_ip:
            return
        peer_info = self.peers.get(self.current_peer_ip)
        if not peer_info:
            return
        conn = peer_info.get("conn")
        if conn:
            conn.send({"type": "typing", "sender": self.username,
                       "ts": datetime.utcnow().isoformat()})

    def _send_seen(self, msg_id: str):
        if not self.current_peer_ip:
            return
        peer_info = self.peers.get(self.current_peer_ip)
        if not peer_info:
            return
        conn = peer_info.get("conn")
        if conn:
            conn.send({"type": "seen", "msg_id": msg_id,
                       "sender": self.username,
                       "ts": datetime.utcnow().isoformat()})

    # ── Network callbacks ──────────────────────────────────────────────────────
    def _on_peer_found(self, ip: str, username: str, port: int):
        if username == self.username:
            return
        new_peer = ip not in self.peers
        if ip not in self.peers:
            conn = PeerConnection(ip, port, self.aes, self.username)
            self.peers[ip] = {"username": username, "port": port,
                              "conn": conn, "last_seen": time.time()}
        else:
            self.peers[ip]["last_seen"] = time.time()
            self.peers[ip]["username"] = username

        if new_peer:
            self.after(0, self._refresh_peer_list)

    def _on_message(self, pkt: dict, from_ip: str):
        # find or create peer entry
        sender = pkt.get("sender", "unknown")
        if from_ip not in self.peers:
            conn = PeerConnection(from_ip, PORT, self.aes, self.username)
            self.peers[from_ip] = {"username": sender, "port": PORT,
                                   "conn": conn, "last_seen": time.time()}
            self.after(0, self._refresh_peer_list)

        msg = dict(pkt)
        msg["peer_ip"] = from_ip
        self.store.add(msg)

        # send seen receipt
        self._send_seen(pkt["id"])
        self.store.mark_seen(pkt["id"], self.username)

        self.after(0, self._redraw_messages)
        self.after(0, lambda: self._flash_taskbar(sender))

    def _on_seen(self, pkt: dict):
        msg_id = pkt.get("msg_id")
        by = pkt.get("sender", "?")
        if msg_id:
            self.store.mark_seen(msg_id, by)
            self.after(0, self._redraw_messages)

    def _on_typing(self, pkt: dict):
        sender = pkt.get("sender", "?")
        if self.current_peer_ip and \
           self.peers.get(self.current_peer_ip, {}).get("username") == sender:
            self.after(0, lambda: self._show_typing(sender))

    def _show_typing(self, sender: str):
        self.typing_label.config(text=f"{sender} is typing…")
        if self.typing_timer:
            self.after_cancel(self.typing_timer)
        self.typing_timer = self.after(3000, lambda: self.typing_label.config(text=""))

    def _flash_taskbar(self, sender: str):
        self.bell()
        original_title = self.title()
        self.title(f"💬 New message from {sender}")
        self.after(3000, lambda: self.title(original_title))

    def _show_status(self, msg: str):
        pass   # could extend to status bar

    # ── Network startup ────────────────────────────────────────────────────────
    def _start_network(self):
        # Start server
        self.server = ChatServer(self.aes,
                                 on_message=self._on_message,
                                 on_seen=self._on_seen,
                                 on_typing=self._on_typing)
        self.server.start()

        # Start discovery
        self.discovery = DiscoveryService(self.username, self._on_peer_found)
        self.discovery.start()

        # Periodic UI refresh
        self._peer_refresh_loop()

    def _peer_refresh_loop(self):
        self._refresh_peer_list()
        self.after(5000, self._peer_refresh_loop)

    def on_close(self):
        self.discovery.stop()
        self.server.stop()
        self.destroy()


# ─── Entry Point ──────────────────────────────────────────────────────────────
def main():
    root = tk.Tk()
    root.withdraw()

    username = simpledialog.askstring("SecureChat", "Enter your username:",
                                      parent=root)
    if not username:
        sys.exit(0)
    username = username.strip()[:20]

    key = simpledialog.askstring("SecureChat",
                                 "Enter shared encryption passphrase:\n"
                                 "(All peers must use the same key)",
                                 parent=root, show="*")
    if key is None:
        sys.exit(0)

    root.destroy()

    app = SecureChatApp(username, key)
    app.protocol("WM_DELETE_WINDOW", app.on_close)
    app.mainloop()


if __name__ == "__main__":
    main()
