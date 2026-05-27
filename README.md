# Secure One-Time File Share

Secure One-Time File Share is a Flask server with a local `tkinter` client for encrypted, one-time file delivery. Users register with a username, password, and X25519 public key. Files are encrypted on the sender's machine, stored on the server as ciphertext, and downloaded exactly once by the intended recipient.

The main code paths are:

- `client/secure_transfer.py` for key handling, encryption, upload, and download/decrypt
- `server/routes.py` for the API
- `server/backend.py` for MongoDB helpers and file storage
- `client/gui_client.py` for the desktop client

## Architecture

- `server/` contains the Flask app, route handlers, MongoDB helpers, and ciphertext storage logic.
- `client/` contains the shared transfer code and the desktop GUI.
- `scripts/` contains maintenance helpers for indexes and orphaned files.
- `tests/` contains crypto, route, and token lifecycle tests.

## How It Works

1. A user creates a local X25519 key pair and registers the public key with the server.
2. The sender signs in and requests the recipient's public key.
3. The sender creates an ephemeral key pair, derives a shared AES-256-GCM key, encrypts the file locally, and uploads only ciphertext.
4. The server stores the encrypted payload and returns a single-use download link.
5. The recipient signs in, downloads the ciphertext once, derives the same AES key locally, and decrypts the file on their machine.

The server stores ciphertext, token metadata, public keys, and password hashes. It does not store plaintext, AES keys, or private keys.

## Setup

1. Create a virtual environment:

   ```bash
   python -m venv .venv
   ```

2. Activate it.

   macOS/Linux:

   ```bash
   source .venv/bin/activate
   ```

   Windows:

   ```powershell
   .venv\Scripts\activate
   ```

3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Create `.env` from `.env.example` and adjust settings as needed.

5. Initialize indexes:

   ```bash
   python -m scripts.init_indexes
   ```

6. Start the server:

   ```bash
   python -m server.app
   ```

The health endpoint is available at `http://localhost:5000/api/health`.

## Desktop Client

Start the GUI with:

```bash
python -m client.gui_client
```

The GUI handles account registration, local key generation, encrypted upload, and one-time download/decrypt from a local `tkinter` app.

## Limits

- The GUI is a local desktop app, not a packaged installer.
- Ciphertext is stored on the local filesystem.
- Expired files may remain on disk until cleanup runs.
