# SecureChat — AES-256 Encrypted LAN Messenger

## Requirements
- Python 3.11+
- All computers must be on the **same LAN / VLAN**

## Install dependencies
```
pip install -r requirements.txt
```

## Run
```
python securechat.py
```

On launch you will be asked for:
1. **Username** — your display name
2. **Shared passphrase** — every person on the network must type the same passphrase; this is used to derive the AES-256 key

## Features
- AES-256-CBC encryption (every packet encrypted)
- Auto peer discovery via UDP broadcast — no manual IP needed
- Real-time chat with multiple peers
- Typing indicators
- Sent / Seen (✓ / ✓✓) receipts
- Peer online/offline status
- Dark-themed Tkinter GUI

## Ports used (open in firewall if needed)
- **55000 TCP** — chat messages
- **55001 UDP** — peer discovery broadcast

## Security notes
- All message payloads are AES-256-CBC encrypted before transmission
- IV is randomised per message (16 random bytes prepended)
- Key is derived via SHA-256 from the shared passphrase
- Only peers using the same passphrase can decrypt messages
