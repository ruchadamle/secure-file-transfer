import base64
import os
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from time import sleep
from tkinter import filedialog, messagebox, ttk
from urllib.parse import urlparse

import requests

from client.secure_transfer import (
    encode_public_key,
    fetch_recipient_public_key,
    generate_private_key,
    load_private_key,
    login_user,
    public_bytes,
    register_user,
    save_private_key,
    save_public_key,
    download_and_decrypt_file,
    encrypt_and_upload_file,
)


def format_expiry_for_local_user(expires_at: str) -> str:
    parsed = datetime.fromisoformat(expires_at)
    local_dt = parsed.astimezone()
    return local_dt.strftime("%m-%d-%Y %I:%M %p").replace(" 0", " ")


class LocalServerProcess:
    def __init__(self, base_url: str):
        parsed = urlparse(base_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = str(parsed.port or (443 if parsed.scheme == "https" else 5000))
        self.process: subprocess.Popen | None = None

    def start(self) -> None:
        env = os.environ.copy()
        env["SERVER_HOST"] = self.host
        env["SERVER_PORT"] = self.port
        env["FLASK_DEBUG"] = "false"
        env["FLASK_ENV"] = "production"

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.process = subprocess.Popen(
            [sys.executable, "-m", "server.app"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )

    def shutdown(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None


class SecureFileShareGUI:
    BG_COLOR = "#eaf3fb"
    PANEL_COLOR = "#ffffff"
    SIDEBAR_COLOR = "#dcecf8"
    HERO_COLOR = "#d7e9f7"
    INPUT_COLOR = "#f4f9fd"
    OUTLINE_COLOR = "#b8cfe2"
    ACCENT_COLOR = "#4f8fbf"
    ACCENT_ACTIVE_COLOR = "#68a4d1"
    TEXT_PRIMARY = "#14263a"
    TEXT_MUTED = "#35526e"
    TEXT_SOFT = "#6a86a1"
    ACCENT_TEXT = "#f8fbff"

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Secure One-Time File Share")
        self.root.geometry("860x620")
        self.root.minsize(760, 560)
        self.local_server_process: LocalServerProcess | None = None

        self.server_var = tk.StringVar(value="http://localhost:5000")
        self.login_username_var = tk.StringVar()
        self.login_password_var = tk.StringVar()
        self.signup_username_var = tk.StringVar()
        self.signup_password_var = tk.StringVar()
        self.auth_token_var = tk.StringVar()
        self.current_user_var = tk.StringVar(value="Not signed in")
        self.key_status_var = tk.StringVar(value="No local keypair selected yet.")
        self.server_status_var = tk.StringVar(value="Checking local server...")
        self.upload_file_var = tk.StringVar()
        self.upload_name_var = tk.StringVar()
        self.recipient_username_var = tk.StringVar()
        self.download_token_var = tk.StringVar()
        self.receiver_private_key_var = tk.StringVar(value="demo/keys/receiver_private.key")
        self.download_output_var = tk.StringVar(value="demo/output/restored.txt")
        self.result_url_var = tk.StringVar()
        self.result_expiry_var = tk.StringVar()
        self.result_recipient_var = tk.StringVar()
        self.status_var = tk.StringVar(
            value="Set up your account on this device, then send or receive a file."
        )

        self._configure_style()
        self._build_layout()
        self._show_page("account")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._ensure_local_server()

    def _configure_style(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        self.root.configure(bg=self.BG_COLOR)

        style.configure("App.TFrame", background=self.BG_COLOR)
        style.configure("Panel.TFrame", background=self.PANEL_COLOR)
        style.configure("Sidebar.TFrame", background=self.SIDEBAR_COLOR)
        style.configure("Hero.TFrame", background=self.HERO_COLOR)
        style.configure("HeroTitle.TLabel", background=self.HERO_COLOR, foreground="#10253a", font=("Segoe UI", 22, "bold"))
        style.configure("HeroText.TLabel", background=self.HERO_COLOR, foreground=self.TEXT_MUTED, font=("Segoe UI", 10))
        style.configure("CardTitle.TLabel", background=self.PANEL_COLOR, foreground=self.TEXT_PRIMARY, font=("Segoe UI", 14, "bold"))
        style.configure("Body.TLabel", background=self.PANEL_COLOR, foreground=self.TEXT_MUTED, font=("Segoe UI", 10))
        style.configure("SidebarTitle.TLabel", background=self.SIDEBAR_COLOR, foreground=self.TEXT_PRIMARY, font=("Segoe UI", 16, "bold"))
        style.configure("SidebarText.TLabel", background=self.SIDEBAR_COLOR, foreground=self.TEXT_MUTED, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=self.BG_COLOR, foreground=self.TEXT_SOFT, font=("Segoe UI", 10))
        style.configure(
            "Loading.Horizontal.TProgressbar",
            troughcolor=self.INPUT_COLOR,
            background=self.ACCENT_COLOR,
            bordercolor=self.OUTLINE_COLOR,
            lightcolor=self.ACCENT_COLOR,
            darkcolor=self.ACCENT_COLOR,
        )
        style.configure("Panel.TLabelframe", background=self.PANEL_COLOR, borderwidth=1, relief="solid", bordercolor=self.OUTLINE_COLOR)
        style.configure("Panel.TLabelframe.Label", background=self.PANEL_COLOR, foreground=self.TEXT_PRIMARY, font=("Segoe UI", 11, "bold"))
        style.configure(
            "Accent.TButton",
            background=self.ACCENT_COLOR,
            foreground=self.ACCENT_TEXT,
            borderwidth=0,
            focusthickness=0,
            padding=(14, 10),
            font=("Segoe UI", 10, "bold"),
        )
        style.map("Accent.TButton", background=[("active", self.ACCENT_ACTIVE_COLOR)], foreground=[("active", self.ACCENT_TEXT)])
        style.configure(
            "Secondary.TButton",
            background=self.INPUT_COLOR,
            foreground=self.TEXT_PRIMARY,
            borderwidth=0,
            focusthickness=0,
            padding=(12, 10),
            font=("Segoe UI", 10),
        )
        style.map("Secondary.TButton", background=[("active", "#e6f1f9")], foreground=[("active", self.TEXT_PRIMARY)])
        style.configure(
            "Nav.TButton",
            background=self.SIDEBAR_COLOR,
            foreground=self.TEXT_PRIMARY,
            borderwidth=0,
            focusthickness=0,
            padding=(14, 12),
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        )
        style.map("Nav.TButton", background=[("active", "#c6def1")], foreground=[("active", self.TEXT_PRIMARY)])
        style.configure(
            "Field.TEntry",
            fieldbackground=self.INPUT_COLOR,
            background=self.INPUT_COLOR,
            foreground=self.TEXT_PRIMARY,
            insertcolor=self.TEXT_PRIMARY,
            bordercolor=self.OUTLINE_COLOR,
            lightcolor=self.OUTLINE_COLOR,
            darkcolor=self.OUTLINE_COLOR,
            padding=10,
        )

    def _build_layout(self) -> None:
        outer = ttk.Frame(self.root, style="App.TFrame")
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(1, weight=1)
        outer.rowconfigure(0, weight=1)

        sidebar = ttk.Frame(outer, style="Sidebar.TFrame", padding=(18, 18))
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.columnconfigure(0, weight=1)

        ttk.Label(sidebar, text="Secure Share", style="SidebarTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(
            sidebar,
            text="One-time encrypted file delivery.",
            style="SidebarText.TLabel",
            wraplength=180,
        ).grid(row=1, column=0, sticky="w", pady=(6, 18))
        ttk.Button(sidebar, text="Account", style="Nav.TButton", command=lambda: self._show_page("account")).grid(
            row=2, column=0, sticky="ew", pady=(0, 8)
        )
        ttk.Button(sidebar, text="Send File", style="Nav.TButton", command=lambda: self._show_page("send")).grid(
            row=3, column=0, sticky="ew", pady=(0, 8)
        )
        ttk.Button(sidebar, text="Receive File", style="Nav.TButton", command=lambda: self._show_page("receive")).grid(
            row=4, column=0, sticky="ew"
        )
        ttk.Label(
            sidebar,
            text="Email or message the one-time link to the recipient after sending.",
            style="SidebarText.TLabel",
            wraplength=180,
        ).grid(row=5, column=0, sticky="w", pady=(24, 0))

        content_wrap = ttk.Frame(outer, style="App.TFrame", padding=20)
        content_wrap.grid(row=0, column=1, sticky="nsew")
        content_wrap.columnconfigure(0, weight=1)
        content_wrap.rowconfigure(0, weight=1)

        canvas = tk.Canvas(content_wrap, background=self.BG_COLOR, highlightthickness=0)
        scrollbar = ttk.Scrollbar(content_wrap, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

        self.container = ttk.Frame(canvas, style="App.TFrame")
        self.container.columnconfigure(0, weight=1)
        canvas_window = canvas.create_window((0, 0), window=self.container, anchor="nw")

        self.container.bind("<Configure>", lambda _event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(canvas_window, width=event.width))
        canvas.bind_all("<MouseWheel>", lambda event: canvas.yview_scroll(int(-1 * (event.delta / 120)), "units"))

        header = ttk.Frame(self.container, style="Hero.TFrame", padding=(28, 24))
        header.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        header.columnconfigure(0, weight=1)

        ttk.Label(header, text="Secure One-Time File Share", style="HeroTitle.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            header,
            text="Set up your account once, send an encrypted file, then share the one-time link however you want.",
            style="HeroText.TLabel",
            wraplength=760,
        ).grid(row=1, column=0, sticky="w", pady=(8, 0))

        summary = ttk.Frame(self.container, style="Panel.TFrame", padding=22)
        summary.grid(row=1, column=0, sticky="ew", pady=(0, 16))
        summary.columnconfigure(0, weight=1)
        summary.columnconfigure(1, weight=1)
        ttk.Label(summary, text="Current Session", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(summary, textvariable=self.current_user_var, style="Body.TLabel", wraplength=320).grid(
            row=1, column=0, sticky="w", pady=(10, 0)
        )
        ttk.Label(summary, textvariable=self.key_status_var, style="Body.TLabel", wraplength=420).grid(
            row=2, column=0, sticky="w", pady=(6, 0)
        )
        ttk.Label(summary, textvariable=self.server_status_var, style="Body.TLabel", wraplength=320).grid(
            row=1, column=1, sticky="w", pady=(10, 0)
        )
        session_actions = ttk.Frame(summary, style="Panel.TFrame")
        session_actions.grid(row=2, column=1, sticky="w", pady=(10, 0))
        ttk.Button(session_actions, text="Sign Out", style="Secondary.TButton", command=self._sign_out).pack(side="left")
        ttk.Button(session_actions, text="Switch Account", style="Accent.TButton", command=self._switch_account).pack(
            side="left", padx=(10, 0)
        )

        self.page_host = ttk.Frame(self.container, style="App.TFrame")
        self.page_host.grid(row=2, column=0, sticky="nsew")
        self.page_host.columnconfigure(0, weight=1)
        self.page_host.rowconfigure(0, weight=1)

        self.pages: dict[str, ttk.Frame] = {}
        self.pages["account"] = self._build_account_page()
        self.pages["send"] = self._build_send_page()
        self.pages["receive"] = self._build_receive_page()

        status_bar = ttk.Label(
            self.container,
            textvariable=self.status_var,
            style="Muted.TLabel",
            wraplength=800,
            anchor="w",
        )
        status_bar.grid(row=3, column=0, sticky="ew", pady=(18, 0))
        self.loading_bar = ttk.Progressbar(
            self.container,
            mode="indeterminate",
            style="Loading.Horizontal.TProgressbar",
        )
        self.loading_bar.grid(row=4, column=0, sticky="ew", pady=(10, 0))
        self.loading_bar.grid_remove()

    def _build_account_page(self) -> ttk.Frame:
        page = ttk.Frame(self.page_host, style="App.TFrame")
        page.grid(row=0, column=0, sticky="nsew")
        page.columnconfigure((0, 1), weight=1)

        login_card = ttk.Frame(page, style="Panel.TFrame", padding=28)
        login_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=(0, 18))
        login_card.columnconfigure(0, weight=1)
        ttk.Label(login_card, text="Log In", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(
            login_card,
            text="Sign in with an existing account to send or receive files on this device.",
            style="Body.TLabel",
            wraplength=320,
        ).grid(row=1, column=0, sticky="w", pady=(8, 16))
        ttk.Label(login_card, text="Username", style="Body.TLabel").grid(row=2, column=0, sticky="w")
        ttk.Entry(login_card, textvariable=self.login_username_var, style="Field.TEntry").grid(
            row=3, column=0, sticky="ew", pady=(6, 0)
        )
        ttk.Label(login_card, text="Password", style="Body.TLabel").grid(row=4, column=0, sticky="w", pady=(12, 0))
        ttk.Entry(login_card, textvariable=self.login_password_var, style="Field.TEntry", show="*").grid(
            row=5, column=0, sticky="ew", pady=(6, 0)
        )
        ttk.Button(login_card, text="Login", style="Accent.TButton", command=self._start_login).grid(
            row=6, column=0, sticky="w", pady=(18, 0)
        )

        signup_card = ttk.Frame(page, style="Panel.TFrame", padding=28)
        signup_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=(0, 18))
        signup_card.columnconfigure(0, weight=1)
        ttk.Label(signup_card, text="Create New Account", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(
            signup_card,
            text="Create keys on this computer, then register a new account with them.",
            style="Body.TLabel",
            wraplength=320,
        ).grid(row=1, column=0, sticky="w", pady=(8, 16))
        ttk.Label(signup_card, text="Username", style="Body.TLabel").grid(row=2, column=0, sticky="w")
        ttk.Entry(signup_card, textvariable=self.signup_username_var, style="Field.TEntry").grid(
            row=3, column=0, sticky="ew", pady=(6, 0)
        )
        ttk.Label(signup_card, text="Password", style="Body.TLabel").grid(row=4, column=0, sticky="w", pady=(12, 0))
        ttk.Entry(signup_card, textvariable=self.signup_password_var, style="Field.TEntry", show="*").grid(
            row=5, column=0, sticky="ew", pady=(6, 0)
        )
        signup_actions = ttk.Frame(signup_card, style="Panel.TFrame")
        signup_actions.grid(row=6, column=0, sticky="w", pady=(18, 0))
        ttk.Button(signup_actions, text="Create Keys", style="Secondary.TButton", command=self._generate_local_keys).pack(
            side="left"
        )
        ttk.Button(signup_actions, text="Register", style="Accent.TButton", command=self._start_register).pack(
            side="left", padx=(10, 0)
        )

        return page

    def _build_send_page(self) -> ttk.Frame:
        page = ttk.Frame(self.page_host, style="App.TFrame")
        page.grid(row=0, column=0, sticky="nsew")
        page.columnconfigure(0, weight=1)

        server_frame = ttk.LabelFrame(page, text="Server", style="Panel.TLabelframe", padding=22)
        server_frame.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        server_frame.columnconfigure(1, weight=1)
        ttk.Label(server_frame, text="Base URL", style="Body.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 12))
        ttk.Entry(server_frame, textvariable=self.server_var, style="Field.TEntry").grid(row=0, column=1, sticky="ew")

        encrypt_frame = ttk.LabelFrame(page, text="Send File", style="Panel.TLabelframe", padding=22)
        encrypt_frame.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        encrypt_frame.columnconfigure(1, weight=1)
        self._add_path_row(encrypt_frame, 0, "Plaintext file", self.upload_file_var, self._choose_upload_file)
        ttk.Label(encrypt_frame, text="Recipient username", style="Body.TLabel").grid(
            row=1, column=0, sticky="w", padx=(0, 12), pady=(12, 0)
        )
        ttk.Entry(encrypt_frame, textvariable=self.recipient_username_var, style="Field.TEntry").grid(
            row=1, column=1, sticky="ew", pady=(12, 0)
        )
        ttk.Label(
            encrypt_frame,
            text="Only .txt files. You do not need to find or paste the recipient public key yourself.",
            style="Body.TLabel",
            wraplength=520,
        ).grid(
            row=2, column=1, sticky="w", pady=(10, 0)
        )
        ttk.Label(encrypt_frame, text="Encrypted filename", style="Body.TLabel").grid(
            row=3, column=0, sticky="w", padx=(0, 12), pady=(12, 0)
        )
        ttk.Entry(encrypt_frame, textvariable=self.upload_name_var, style="Field.TEntry").grid(
            row=3, column=1, sticky="ew", pady=(12, 0)
        )
        ttk.Button(
            encrypt_frame,
            text="Encrypt And Upload",
            style="Accent.TButton",
            command=self._start_upload,
        ).grid(row=3, column=2, sticky="ew", padx=(12, 0), pady=(12, 0))

        result_frame = ttk.LabelFrame(page, text="Share This Link", style="Panel.TLabelframe", padding=22)
        result_frame.grid(row=2, column=0, sticky="ew")
        result_frame.columnconfigure(1, weight=1)
        ttk.Label(result_frame, text="One-time URL", style="Body.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 12))
        ttk.Entry(result_frame, textvariable=self.result_url_var, style="Field.TEntry").grid(row=0, column=1, sticky="ew")
        ttk.Button(result_frame, text="Copy Link", style="Secondary.TButton", command=self._copy_result_url).grid(
            row=0, column=2, padx=(12, 0)
        )
        ttk.Label(result_frame, text="Expires at", style="Body.TLabel").grid(
            row=1, column=0, sticky="w", padx=(0, 12), pady=(12, 0)
        )
        ttk.Entry(result_frame, textvariable=self.result_expiry_var, style="Field.TEntry").grid(
            row=1, column=1, sticky="ew", pady=(12, 0)
        )
        ttk.Label(result_frame, text="Recipient", style="Body.TLabel").grid(
            row=2, column=0, sticky="w", padx=(0, 12), pady=(12, 0)
        )
        ttk.Entry(result_frame, textvariable=self.result_recipient_var, style="Field.TEntry").grid(
            row=2, column=1, sticky="ew", pady=(12, 0)
        )
        ttk.Button(result_frame, text="Copy Recipient", style="Secondary.TButton", command=self._copy_result_recipient).grid(
            row=2, column=2, padx=(12, 0), pady=(12, 0)
        )
        ttk.Label(
            result_frame,
            text="Share the link with the intended recipient. They must also be signed in as that recipient to download it.",
            style="Body.TLabel",
            wraplength=720,
            justify="left",
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(16, 0))
        ttk.Button(result_frame, text="Go To Receive File", style="Accent.TButton", command=self._seed_decrypt_page).grid(
            row=4, column=2, padx=(12, 0), pady=(20, 0), sticky="ew"
        )

        return page

    def _build_receive_page(self) -> ttk.Frame:
        page = ttk.Frame(self.page_host, style="App.TFrame")
        page.grid(row=0, column=0, sticky="nsew")
        page.columnconfigure(0, weight=1)

        server_frame = ttk.LabelFrame(page, text="Server", style="Panel.TLabelframe", padding=22)
        server_frame.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        server_frame.columnconfigure(1, weight=1)
        ttk.Label(server_frame, text="Base URL", style="Body.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 12))
        ttk.Entry(server_frame, textvariable=self.server_var, style="Field.TEntry").grid(row=0, column=1, sticky="ew")

        decrypt_frame = ttk.LabelFrame(page, text="Receive File", style="Panel.TLabelframe", padding=22)
        decrypt_frame.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        decrypt_frame.columnconfigure(1, weight=1)
        ttk.Label(decrypt_frame, text="Token or URL", style="Body.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 12))
        ttk.Entry(decrypt_frame, textvariable=self.download_token_var, style="Field.TEntry").grid(row=0, column=1, sticky="ew")
        self._add_path_row(
            decrypt_frame,
            1,
            "My private key",
            self.receiver_private_key_var,
            self._choose_receiver_private_key,
        )
        ttk.Label(
            decrypt_frame,
            text="Choose your private key file for this account.",
            style="Body.TLabel",
            wraplength=520,
        ).grid(row=2, column=1, sticky="w", pady=(12, 0))
        self._add_path_row(decrypt_frame, 3, "Output file", self.download_output_var, self._choose_output_file)
        ttk.Button(
            decrypt_frame,
            text="Download And Decrypt",
            style="Accent.TButton",
            command=self._start_download,
        ).grid(row=4, column=2, sticky="ew", padx=(12, 0), pady=(12, 0))
        return page

    def _show_page(self, name: str) -> None:
        for page_name, frame in self.pages.items():
            if page_name == name:
                frame.tkraise()
        if name == "send":
            self.status_var.set("Choose a file and the recipient username. The app handles public keys automatically.")
        elif name == "receive":
            self.status_var.set("Paste a link, then use your own private key to decrypt.")
        else:
            self.status_var.set("Set up or switch your account on this device.")

    def _is_local_server_url(self) -> bool:
        parsed = urlparse(self.server_var.get().strip())
        return (parsed.hostname or "").lower() in {"127.0.0.1", "localhost"}

    def _server_is_running(self) -> bool:
        try:
            response = requests.get(f"{self.server_var.get().strip().rstrip('/')}/api/health", timeout=2)
            return response.ok
        except requests.RequestException:
            return False

    def _ensure_local_server(self) -> None:
        if not self._is_local_server_url() or self._server_is_running():
            if self._server_is_running():
                self.server_status_var.set("Server is available at the current URL.")
            else:
                self.server_status_var.set("Using a custom server URL.")
            return
        try:
            self.local_server_process = LocalServerProcess(self.server_var.get().strip())
            self.local_server_process.start()
            for _ in range(20):
                if self._server_is_running():
                    self.server_status_var.set("Local server is running.")
                    self.status_var.set("Started the local server.")
                    return
                sleep(0.1)
            self.server_status_var.set("Local server was started. It may still be warming up.")
            self.status_var.set("Started the local server. It may need a moment.")
        except Exception as error:
            self.server_status_var.set(f"Server issue: {error}")
            self.status_var.set(f"Could not start the local server: {error}")

    def _add_path_row(self, frame, row: int, label: str, variable: tk.StringVar, callback) -> None:
        ttk.Label(frame, text=label, style="Body.TLabel").grid(
            row=row, column=0, sticky="w", padx=(0, 12), pady=(12 if row else 0, 0)
        )
        ttk.Entry(frame, textvariable=variable, style="Field.TEntry").grid(
            row=row, column=1, sticky="ew", pady=(12 if row else 0, 0)
        )
        ttk.Button(frame, text="Browse", style="Secondary.TButton", command=callback).grid(
            row=row, column=2, padx=(12, 0), pady=(12 if row else 0, 0)
        )

    def _choose_upload_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Choose plaintext file to encrypt",
            filetypes=[("Text files", "*.txt")],
        )
        if chosen:
            self.upload_file_var.set(chosen)
            if not self.upload_name_var.get().strip():
                self.upload_name_var.set(f"{Path(chosen).stem}.bin")

    def _choose_receiver_private_key(self) -> None:
        chosen = filedialog.askopenfilename(title="Choose receiver private key")
        if chosen:
            self.receiver_private_key_var.set(chosen)
            self.key_status_var.set(f"Using local private key: {chosen}")

    def _choose_output_file(self) -> None:
        chosen = filedialog.asksaveasfilename(title="Choose decrypted output file")
        if chosen:
            self.download_output_var.set(chosen)

    def _copy_value(self, value: str, empty_title: str, empty_message: str, success_message: str) -> None:
        if not value.strip():
            messagebox.showinfo(empty_title, empty_message)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value.strip())
        self.status_var.set(success_message)

    def _copy_result_url(self) -> None:
        self._copy_value(
            self.result_url_var.get(),
            "No Link",
            "There is no link to copy yet.",
            "Link copied to clipboard.",
        )

    def _copy_result_recipient(self) -> None:
        self._copy_value(
            self.result_recipient_var.get(),
            "No Recipient",
            "There is no recipient to copy yet.",
            "Recipient copied to clipboard.",
        )

    def _seed_decrypt_page(self) -> None:
        self._show_page("receive")

    def _start_upload(self) -> None:
        if not self.upload_file_var.get().strip():
            messagebox.showerror("Missing File", "Choose a .txt file before encrypting.")
            return
        if not self.recipient_username_var.get().strip():
            messagebox.showerror("Missing Recipient", "Enter the recipient username.")
            return
        if Path(self.upload_file_var.get().strip()).suffix.lower() != ".txt":
            messagebox.showerror("Unsupported File", "Only .txt files are allowed here.")
            return
        if not self.auth_token_var.get().strip():
            messagebox.showerror("Not Signed In", "Register or log in before uploading.")
            return
        self._ensure_local_server()
        self._run_in_thread(self._upload_worker)

    def _start_download(self) -> None:
        if not self.download_token_var.get().strip():
            messagebox.showerror("Missing Link", "Enter a link or token before decrypting.")
            return
        if not self.receiver_private_key_var.get().strip():
            messagebox.showerror("Missing Key", "Choose the receiver private key file.")
            return
        if not self.auth_token_var.get().strip():
            messagebox.showerror("Not Signed In", "Log in as the intended recipient before downloading.")
            return
        self._ensure_local_server()
        self._run_in_thread(self._download_worker)

    def _start_register(self) -> None:
        self._ensure_local_server()
        self._run_in_thread(self._register_worker)

    def _start_login(self) -> None:
        self._ensure_local_server()
        self._run_in_thread(self._login_worker)

    def _run_in_thread(self, target) -> None:
        threading.Thread(target=target, daemon=True).start()

    def _set_loading(self, active: bool) -> None:
        def update() -> None:
            if active:
                self.loading_bar.grid()
                self.loading_bar.start(12)
            else:
                self.loading_bar.stop()
                self.loading_bar.grid_remove()

        self.root.after(0, update)

    def _upload_worker(self) -> None:
        self._set_loading(True)
        self._set_status("Encrypting and uploading...")
        try:
            sender_private_key = generate_private_key()
            receiver_public_key = fetch_recipient_public_key(
                self.server_var.get().strip(),
                self.recipient_username_var.get().strip(),
                self.auth_token_var.get().strip(),
            )
            payload = encrypt_and_upload_file(
                plaintext_path=self.upload_file_var.get().strip(),
                server=self.server_var.get().strip(),
                upload_name=self.upload_name_var.get().strip() or None,
                recipient_username=self.recipient_username_var.get().strip(),
                auth_token=self.auth_token_var.get().strip(),
                sender_private_key=sender_private_key,
                receiver_public_key_bytes=base64.b64decode(receiver_public_key.encode("ascii")),
            )
        except Exception as error:
            self._set_loading(False)
            self._show_error(f"Upload failed: {error}")
            return

        def finish() -> None:
            self._set_loading(False)
            self.result_url_var.set(payload["download_url"])
            self.result_expiry_var.set(format_expiry_for_local_user(payload["expires_at"]))
            self.result_recipient_var.set(payload["recipient_username"])
            self.status_var.set("Upload complete. Share the link with the recipient.")

        self.root.after(0, finish)

    def _download_worker(self) -> None:
        self._set_loading(True)
        self._set_status("Downloading and decrypting...")
        try:
            output_path = download_and_decrypt_file(
                token_or_url=self.download_token_var.get().strip(),
                output_path=self.download_output_var.get().strip(),
                server=self.server_var.get().strip(),
                auth_token=self.auth_token_var.get().strip(),
                receiver_private_key=load_private_key(self.receiver_private_key_var.get().strip()),
            )
        except Exception as error:
            self._set_loading(False)
            self._show_error(f"Download failed: {error}")
            return

        def finish() -> None:
            self._set_loading(False)
            self.status_var.set(f"Done. Saved file to {output_path}.")
            messagebox.showinfo("Success", f"Decrypted file written to:\n{output_path}")

        self.root.after(0, finish)

    def _register_worker(self) -> None:
        self._set_status("Registering account...")
        try:
            username = self.signup_username_var.get().strip().lower()
            password = self.signup_password_var.get().strip()
            if not username:
                raise ValueError("Enter a username before registering.")
            if not password:
                raise ValueError("Enter a password before registering.")
            private_path, _public_path = self._key_paths_for_user(username)
            if not private_path.exists():
                raise ValueError("Create local keys in the Sign Up card before registering.")
            private_key = load_private_key(private_path)
            public_key = encode_public_key(public_bytes(private_key))
            payload = register_user(self.server_var.get().strip(), username, password, public_key)
        except Exception as error:
            self._show_error(f"Registration failed: {error}")
            return

        def finish() -> None:
            self.auth_token_var.set(payload["auth_token"])
            self.current_user_var.set(f"Signed in as {payload['username']}")
            self.signup_password_var.set("")
            self._set_private_key_path_for_user(payload["username"])
            self.status_var.set("Account created and signed in.")

        self.root.after(0, finish)

    def _login_worker(self) -> None:
        self._set_status("Signing in...")
        try:
            username = self.login_username_var.get().strip().lower()
            if not username:
                raise ValueError("Enter a username before logging in.")
            payload = login_user(
                self.server_var.get().strip(),
                username,
                self.login_password_var.get().strip(),
            )
        except Exception as error:
            self._show_error(f"Login failed: {error}")
            return

        def finish() -> None:
            self.auth_token_var.set(payload["auth_token"])
            self.current_user_var.set(f"Signed in as {payload['username']}")
            self.login_password_var.set("")
            self._set_private_key_path_for_user(payload["username"])
            self.status_var.set("Signed in.")

        self.root.after(0, finish)

    def _key_paths_for_user(self, username: str) -> tuple[Path, Path]:
        safe_username = (username or "my_account").strip().lower().replace(" ", "_")
        keys_dir = Path("demo/keys")
        keys_dir.mkdir(parents=True, exist_ok=True)
        return keys_dir / f"{safe_username}_private.key", keys_dir / f"{safe_username}_public.key"

    def _create_local_keypair(self, username: str) -> Path:
        private_path, public_path = self._key_paths_for_user(username)
        private_key = generate_private_key()
        save_private_key(private_path, private_key)
        save_public_key(public_path, public_bytes(private_key))
        return private_path

    def _ensure_local_private_key(self, username: str) -> str:
        private_path, _public_path = self._key_paths_for_user(username)
        if not private_path.exists():
            self._create_local_keypair(username)
        self.receiver_private_key_var.set(str(private_path))
        self.key_status_var.set(f"Using local private key for {username}: {private_path}")
        return str(private_path)

    def _set_private_key_path_for_user(self, username: str) -> None:
        private_path, _public_path = self._key_paths_for_user(username)
        if private_path.exists():
            self.receiver_private_key_var.set(str(private_path))
            self.key_status_var.set(f"Using local private key for {username}: {private_path}")
        else:
            self.receiver_private_key_var.set("")
            self.key_status_var.set(
                f"No local private key found for {username} on this device. Use the original key file for this account or register a new account on this device."
            )

    def _generate_local_keys(self) -> None:
        try:
            username = self.signup_username_var.get().strip().lower() or "my_account"
            private_path = self._create_local_keypair(username)
            self.receiver_private_key_var.set(str(private_path))
            self.key_status_var.set(f"Created local keypair for {username}: {private_path}")
            self.status_var.set("Local keys created for sign-up. Register this account next.")
        except Exception as error:
            messagebox.showerror("Key Generation Failed", str(error))

    def _sign_out(self) -> None:
        self.auth_token_var.set("")
        self.current_user_var.set("Not signed in")
        self.download_token_var.set("")
        self.receiver_private_key_var.set("")
        self.status_var.set("Signed out.")

    def _switch_account(self) -> None:
        self._sign_out()
        self.login_username_var.set("")
        self.login_password_var.set("")
        self.signup_username_var.set("")
        self.signup_password_var.set("")
        self.result_url_var.set("")
        self.result_expiry_var.set("")
        self.result_recipient_var.set("")
        self.key_status_var.set("Create keys only for a new account on this device, or use the original private key for an existing account.")
        self.status_var.set("Ready to switch accounts.")
        self._show_page("account")

    def _set_status(self, message: str) -> None:
        self.root.after(0, lambda: self.status_var.set(message))

    def _show_error(self, message: str) -> None:
        def finish() -> None:
            self.status_var.set(message)
            messagebox.showerror("Secure One-Time File Share", message)

        self.root.after(0, finish)

    def _on_close(self) -> None:
        if self.local_server_process is not None:
            self.local_server_process.shutdown()
            self.local_server_process = None
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    SecureFileShareGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
