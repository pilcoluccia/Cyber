"""
SecureVault - Graphical User Interface
========================================
Tkinter-based desktop GUI with the following screens:

  * LoginFrame     – username / password entry
  * RegisterFrame  – new account creation with policy hints
  * TwoFASetupFrame – QR code display and TOTP verification
  * TwoFAVerifyFrame – TOTP code entry at login
  * DashboardFrame  – main application (encrypt / decrypt / activity log)
  * AdminFrame      – user management (admin role only)

Security UI decisions
---------------------
- No plaintext passwords are ever stored in widget variables beyond use.
- Session timeout check runs on a 10-second Tkinter after() loop; the GUI
  locks itself when validate_session() returns None.
- File paths are validated before being passed to the crypto engine.
- Error messages shown to the user are generic; details go to the log file.
- The admin panel is only constructed when the session has 'manage_users'.

SSDLC Phase: Implementation (Phase 4)
"""

import io
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Optional
from pathlib import Path
from PIL import Image, ImageTk

import auth
import crypto_engine
from auth import AuthResult, Session
from config import SESSION_TIMEOUT_SECONDS, ENCRYPTED_FILE_EXTENSION
from database import Database
from security_logger import get_logger

_logger = get_logger()
_db = Database()

# Colour palette
_BG        = "#1e1e2e"
_SURFACE   = "#313244"
_ACCENT    = "#89b4fa"
_SUCCESS   = "#a6e3a1"
_DANGER    = "#f38ba8"
_TEXT      = "#cdd6f4"
_SUBTEXT   = "#a6adc8"
_FONT_H1   = ("Segoe UI", 18, "bold")
_FONT_H2   = ("Segoe UI", 13, "bold")
_FONT_BODY = ("Segoe UI", 11)
_FONT_MONO = ("Consolas", 10)


# ---------------------------------------------------------------------------
# Reusable widget helpers
# ---------------------------------------------------------------------------

def _styled_button(
    parent: tk.Widget,
    text: str,
    command,
    bg: str = _ACCENT,
    fg: str = "#1e1e2e",
    width: int = 20,
) -> tk.Button:
    """Return a consistently styled Button widget."""
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        font=_FONT_BODY,
        relief="flat",
        width=width,
        cursor="hand2",
        pady=6,
    )


def _styled_label(
    parent: tk.Widget,
    text: str,
    font=_FONT_BODY,
    fg: str = _TEXT,
) -> tk.Label:
    return tk.Label(parent, text=text, bg=_BG, fg=fg, font=font)


def _styled_entry(
    parent: tk.Widget,
    show: str = "",
    width: int = 30,
) -> tk.Entry:
    return tk.Entry(
        parent,
        show=show,
        width=width,
        bg=_SURFACE,
        fg=_TEXT,
        insertbackground=_TEXT,
        relief="flat",
        font=_FONT_BODY,
    )


# ---------------------------------------------------------------------------
# Login Screen
# ---------------------------------------------------------------------------

class LoginFrame(tk.Frame):
    """
    Username / password login screen.
    On success, transitions to TwoFAVerifyFrame or DashboardFrame depending
    on whether the account has TOTP enabled.
    """

    def __init__(self, master: "App") -> None:
        super().__init__(master, bg=_BG)
        self._app = master
        self._build_ui()

    def _build_ui(self) -> None:
        """Construct and lay out all widgets."""
        self.columnconfigure(0, weight=1)

        _styled_label(self, "SecureVault", font=_FONT_H1, fg=_ACCENT).grid(
            row=0, column=0, pady=(40, 4)
        )
        _styled_label(self, "Secure File Encryption", fg=_SUBTEXT).grid(row=1, column=0)

        form = tk.Frame(self, bg=_BG)
        form.grid(row=2, column=0, pady=30)

        _styled_label(form, "Username").grid(row=0, column=0, sticky="w", pady=4)
        self._username_var = tk.StringVar()
        self._username_entry = _styled_entry(form)
        self._username_entry.grid(row=1, column=0, pady=(0, 12))
        self._username_entry.config(textvariable=self._username_var)

        _styled_label(form, "Password").grid(row=2, column=0, sticky="w", pady=4)
        self._password_var = tk.StringVar()
        self._password_entry = _styled_entry(form, show="•")
        self._password_entry.grid(row=3, column=0, pady=(0, 8))
        self._password_entry.config(textvariable=self._password_var)

        self._show_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            form,
            text="Show password",
            variable=self._show_var,
            command=self._toggle_pw_visibility,
            bg=_BG,
            fg=_SUBTEXT,
            selectcolor=_SURFACE,
            activebackground=_BG,
            font=_FONT_BODY,
        ).grid(row=4, column=0, sticky="w")

        self._status_label = _styled_label(form, "", fg=_DANGER)
        self._status_label.grid(row=5, column=0, pady=8)

        _styled_button(form, "Login", self._on_login).grid(row=6, column=0, pady=4)
        _styled_button(
            form, "Create Account", self._go_register, bg=_SURFACE, fg=_TEXT
        ).grid(row=7, column=0, pady=4)

        # Bind Enter key for convenience
        self._password_entry.bind("<Return>", lambda _e: self._on_login())

    def _toggle_pw_visibility(self) -> None:
        """Show or hide the password characters."""
        self._password_entry.config(show="" if self._show_var.get() else "•")

    def _on_login(self) -> None:
        """Handle login button press."""
        username = self._username_var.get()
        password = self._password_var.get()

        # Clear password field immediately after reading
        self._password_var.set("")

        if not username or not password:
            self._set_status("Please enter username and password.")
            return

        result: AuthResult = auth.login(username, password)

        if not result.success:
            self._set_status(result.message)
            return

        self._set_status("")

        if result.requires_2fa:
            self._app.show_frame(
                TwoFAVerifyFrame,
                user_id=result.user_id,
                username=result.username,
                role=result.role,
            )
        else:
            self._app.start_session(result)

    def _go_register(self) -> None:
        self._app.show_frame(RegisterFrame)

    def _set_status(self, msg: str) -> None:
        self._status_label.config(text=msg)


# ---------------------------------------------------------------------------
# Registration Screen
# ---------------------------------------------------------------------------

class RegisterFrame(tk.Frame):
    """New user registration screen with live password-policy feedback."""

    def __init__(self, master: "App") -> None:
        super().__init__(master, bg=_BG)
        self._app = master
        self._build_ui()

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)

        _styled_label(self, "Create Account", font=_FONT_H1, fg=_ACCENT).grid(
            row=0, column=0, pady=(30, 4)
        )

        form = tk.Frame(self, bg=_BG)
        form.grid(row=1, column=0, pady=20)

        _styled_label(form, "Username").grid(row=0, column=0, sticky="w")
        self._username_var = tk.StringVar()
        _styled_entry(form).grid(row=1, column=0, pady=(0, 10))
        form.grid_slaves(row=1, column=0)[0].config(textvariable=self._username_var)

        _styled_label(form, "Password").grid(row=2, column=0, sticky="w")
        self._password_var = tk.StringVar()
        self._pw_entry = _styled_entry(form, show="•")
        self._pw_entry.grid(row=3, column=0, pady=(0, 4))
        self._pw_entry.config(textvariable=self._password_var)
        self._pw_entry.bind("<KeyRelease>", self._update_policy_display)

        self._policy_label = tk.Label(
            form,
            text="",
            bg=_BG,
            fg=_SUBTEXT,
            font=("Segoe UI", 9),
            justify="left",
            wraplength=280,
        )
        self._policy_label.grid(row=4, column=0, sticky="w", pady=(0, 8))

        _styled_label(form, "Confirm Password").grid(row=5, column=0, sticky="w")
        self._confirm_var = tk.StringVar()
        _styled_entry(form, show="•").grid(row=6, column=0, pady=(0, 10))
        form.grid_slaves(row=6, column=0)[0].config(textvariable=self._confirm_var)

        _styled_label(form, "Role").grid(row=7, column=0, sticky="w")
        self._role_var = tk.StringVar(value="user")
        role_menu = ttk.Combobox(
            form, textvariable=self._role_var, values=["user", "admin"],
            state="readonly", width=28, font=_FONT_BODY,
        )
        role_menu.grid(row=8, column=0, pady=(0, 10))

        self._status_label = _styled_label(form, "", fg=_DANGER)
        self._status_label.grid(row=9, column=0, pady=4)

        _styled_button(form, "Register", self._on_register).grid(row=10, column=0, pady=4)
        _styled_button(
            form, "Back to Login", self._go_login, bg=_SURFACE, fg=_TEXT
        ).grid(row=11, column=0, pady=4)

    def _update_policy_display(self, _event=None) -> None:
        """Live-update the password policy checklist as the user types."""
        pw = self._password_var.get()
        import re as _re
        checks = [
            (len(pw) >= 12,           "✔ At least 12 characters"),
            (bool(_re.search(r"[A-Z]", pw)), "✔ Uppercase letter"),
            (bool(_re.search(r"[a-z]", pw)), "✔ Lowercase letter"),
            (bool(_re.search(r"\d",    pw)), "✔ Digit"),
            (
                any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in pw),
                "✔ Special character",
            ),
        ]
        lines = []
        for ok, text in checks:
            colour_marker = "" if ok else "✘ " + text[2:]
            lines.append(text if ok else colour_marker)
        self._policy_label.config(text="\n".join(lines))

    def _on_register(self) -> None:
        """Validate inputs and call auth.register_user()."""
        username = self._username_var.get().strip()
        password = self._password_var.get()
        confirm  = self._confirm_var.get()
        role     = self._role_var.get()

        self._confirm_var.set("")

        if not username or not password:
            self._set_status("All fields are required.")
            return

        if password != confirm:
            self._password_var.set("")
            self._set_status("Passwords do not match.")
            return

        result = auth.register_user(username, password, role)
        self._password_var.set("")

        if result.success:
            messagebox.showinfo(
                "Account Created",
                "Account created successfully!\n\nYou can now log in.",
            )
            self._app.show_frame(LoginFrame)
        else:
            self._set_status(result.message)

    def _go_login(self) -> None:
        self._app.show_frame(LoginFrame)

    def _set_status(self, msg: str) -> None:
        self._status_label.config(text=msg)


# ---------------------------------------------------------------------------
# 2FA Setup Screen
# ---------------------------------------------------------------------------

class TwoFASetupFrame(tk.Frame):
    """
    Display a TOTP QR code and confirm enrollment with the first code.
    The QR code image is held in memory only; it is never written to disk.
    """

    def __init__(self, master: "App", user_id: int, username: str) -> None:
        super().__init__(master, bg=_BG)
        self._app      = master
        self._user_id  = user_id
        self._username = username
        self._build_ui()

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)

        _styled_label(self, "Set Up 2FA", font=_FONT_H1, fg=_ACCENT).grid(
            row=0, column=0, pady=(20, 4)
        )
        _styled_label(
            self,
            "Scan this QR code with your authenticator app\n(Google Authenticator, Authy, etc.)",
            fg=_SUBTEXT,
        ).grid(row=1, column=0, pady=4)

        secret, uri = auth.generate_totp_secret(self._user_id, self._username)

        # Render QR code in memory – no temp file
        qr_pil  = auth.generate_totp_qr_image(uri)
        qr_img  = qr_pil.resize((220, 220), Image.LANCZOS)
        self._qr_photo = ImageTk.PhotoImage(qr_img)

        tk.Label(self, image=self._qr_photo, bg=_BG, relief="flat").grid(
            row=2, column=0, pady=16
        )

        _styled_label(
            self,
            f"Manual key: {secret}",
            font=_FONT_MONO,
            fg=_ACCENT,
        ).grid(row=3, column=0, pady=4)

        form = tk.Frame(self, bg=_BG)
        form.grid(row=4, column=0, pady=10)

        _styled_label(form, "Enter the 6-digit code to confirm:").grid(
            row=0, column=0, pady=4
        )
        self._code_var = tk.StringVar()
        code_entry = _styled_entry(form, width=14)
        code_entry.config(textvariable=self._code_var)
        code_entry.grid(row=1, column=0, pady=4)
        code_entry.bind("<Return>", lambda _e: self._on_confirm())

        self._status_label = _styled_label(form, "", fg=_DANGER)
        self._status_label.grid(row=2, column=0, pady=4)

        _styled_button(form, "Confirm & Enable 2FA", self._on_confirm).grid(
            row=3, column=0, pady=6
        )
        _styled_button(
            form, "Skip (not recommended)", self._on_skip, bg=_SURFACE, fg=_SUBTEXT
        ).grid(row=4, column=0, pady=4)

    def _on_confirm(self) -> None:
        code = self._code_var.get().strip()
        self._code_var.set("")

        if len(code) != 6 or not code.isdigit():
            self._status_label.config(text="Enter a valid 6-digit code.")
            return

        if auth.confirm_totp_setup(self._user_id, self._username, code):
            messagebox.showinfo("2FA Enabled", "Two-factor authentication is now active.")
            self._app.show_frame(LoginFrame)
        else:
            self._status_label.config(text="Incorrect code. Try again.")

    def _on_skip(self) -> None:
        self._app.show_frame(LoginFrame)


# ---------------------------------------------------------------------------
# 2FA Verification Screen (during login)
# ---------------------------------------------------------------------------

class TwoFAVerifyFrame(tk.Frame):
    """Prompt for TOTP code after correct password entry."""

    def __init__(
        self,
        master: "App",
        user_id: int,
        username: str,
        role: str,
    ) -> None:
        super().__init__(master, bg=_BG)
        self._app      = master
        self._user_id  = user_id
        self._username = username
        self._role     = role
        self._build_ui()

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)

        _styled_label(self, "Two-Factor Authentication", font=_FONT_H1, fg=_ACCENT).grid(
            row=0, column=0, pady=(50, 8)
        )
        _styled_label(
            self,
            f"Welcome, {self._username}\nEnter the code from your authenticator app.",
            fg=_SUBTEXT,
        ).grid(row=1, column=0, pady=8)

        form = tk.Frame(self, bg=_BG)
        form.grid(row=2, column=0, pady=20)

        self._code_var = tk.StringVar()
        entry = _styled_entry(form, width=14)
        entry.config(textvariable=self._code_var)
        entry.grid(row=0, column=0, pady=8)
        entry.focus_set()
        entry.bind("<Return>", lambda _e: self._on_verify())

        self._status_label = _styled_label(form, "", fg=_DANGER)
        self._status_label.grid(row=1, column=0, pady=4)

        _styled_button(form, "Verify", self._on_verify).grid(row=2, column=0, pady=6)
        _styled_button(
            form, "Back", lambda: self._app.show_frame(LoginFrame), bg=_SURFACE, fg=_TEXT
        ).grid(row=3, column=0, pady=4)

    def _on_verify(self) -> None:
        code = self._code_var.get().strip()
        self._code_var.set("")

        if len(code) != 6 or not code.isdigit():
            self._status_label.config(text="Enter a valid 6-digit code.")
            return

        result = auth.verify_totp(self._user_id, self._username, code)
        if result.success:
            self._app.start_session(result)
        else:
            self._status_label.config(text=result.message)


# ---------------------------------------------------------------------------
# Main Dashboard
# ---------------------------------------------------------------------------

class DashboardFrame(tk.Frame):
    """
    Primary application screen after authentication.
    Features: encrypt file, decrypt file, activity log, logout.
    Admin users also see a button to open the admin panel.
    """

    def __init__(self, master: "App", session: Session) -> None:
        super().__init__(master, bg=_BG)
        self._app     = master
        self._session = session
        self._build_ui()
        self._refresh_log()

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        # Header bar
        header = tk.Frame(self, bg=_SURFACE)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        header.columnconfigure(1, weight=1)

        _styled_label(header, "SecureVault", font=_FONT_H2, fg=_ACCENT).grid(
            row=0, column=0, padx=16, pady=10
        )
        role_text = f"  {self._session.username}  |  Role: {self._session.role.upper()}"
        _styled_label(header, role_text, fg=_SUBTEXT).grid(row=0, column=1, sticky="w")

        # Timeout countdown
        self._timer_var = tk.StringVar(value="")
        tk.Label(
            header,
            textvariable=self._timer_var,
            bg=_SURFACE,
            fg=_DANGER,
            font=_FONT_BODY,
        ).grid(row=0, column=2, padx=16)

        # Action buttons
        btn_frame = tk.Frame(self, bg=_BG)
        btn_frame.grid(row=1, column=0, pady=10)

        _styled_button(btn_frame, "Encrypt File", self._on_encrypt).grid(
            row=0, column=0, padx=10
        )
        _styled_button(btn_frame, "Decrypt File", self._on_decrypt).grid(
            row=0, column=1, padx=10
        )

        if "manage_users" in self._session.permissions:
            _styled_button(
                btn_frame, "Admin Panel", self._open_admin, bg="#fab387", fg="#1e1e2e"
            ).grid(row=0, column=2, padx=10)

        _styled_button(
            btn_frame, "Setup 2FA", self._on_setup_2fa, bg=_SURFACE, fg=_TEXT
        ).grid(row=0, column=3, padx=10)

        _styled_button(
            btn_frame, "Logout", self._on_logout, bg=_DANGER, fg="#1e1e2e"
        ).grid(row=0, column=4, padx=10)

        # Activity log
        _styled_label(self, "Activity Log", font=_FONT_H2, fg=_ACCENT).grid(
            row=2, column=0, sticky="w", padx=20
        )

        log_frame = tk.Frame(self, bg=_SURFACE, relief="flat")
        log_frame.grid(row=3, column=0, sticky="nsew", padx=20, pady=(4, 20))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)

        self._log_text = scrolledtext.ScrolledText(
            log_frame,
            bg=_SURFACE,
            fg=_TEXT,
            font=_FONT_MONO,
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self._log_text.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)

        # Session timeout polling (every 10 s)
        self._poll_session()

    # ------------------------------------------------------------------
    # File operations
    # ------------------------------------------------------------------

    def _on_encrypt(self) -> None:
        """
        Open a file dialog, encrypt the selected file, then offer to
        securely delete the original (3-pass overwrite before unlink).
        """
        src = filedialog.askopenfilename(title="Select file to encrypt")
        if not src:
            return

        src_path = Path(src)

        # Warn if output already exists
        out = src_path.with_suffix(src_path.suffix + ENCRYPTED_FILE_EXTENSION)
        if out.exists():
            if not messagebox.askyesno(
                "Overwrite?", f"Encrypted file already exists:\n{out}\n\nOverwrite?"
            ):
                return

        password = self._ask_password("Encryption password")
        if password is None:
            return

        encrypted_ok = False
        try:
            result_path = crypto_engine.encrypt_file(
                src, str(out), password, self._session.username
            )
            encrypted_ok = True
            _db.log_event(
                "FILE_ENCRYPT",
                user_id=self._session.user_id,
                username=self._session.username,
                details=f"output={Path(result_path).name}",
                success=True,
            )
        except Exception as exc:
            _logger.log_error("ENCRYPT", str(exc), self._session.username)
            messagebox.showerror(
                "Encryption Failed", "Could not encrypt the file. See log for details."
            )
        finally:
            password = ""  # type: ignore[assignment]

        if not encrypted_ok:
            self._refresh_log()
            return

        # Ask whether to securely delete the original
        delete_original = messagebox.askyesno(
            "Encryption successful",
            f"File encrypted successfully:\n{result_path}\n\n"
            "Do you want to SECURELY DELETE the original file?\n\n"
            "Yes  → original is overwritten 3 times then deleted (recommended)\n"
            "No   → original file is kept as-is",
        )

        if delete_original:
            if crypto_engine.secure_delete(src, self._session.username):
                _db.log_event(
                    "FILE_SECURE_DELETE",
                    user_id=self._session.user_id,
                    username=self._session.username,
                    details=f"file={src_path.name}",
                    success=True,
                )
                messagebox.showinfo(
                    "Done",
                    f"Original securely deleted.\nEncrypted file kept at:\n{result_path}",
                )
            else:
                messagebox.showwarning(
                    "Warning", "Could not securely delete the original file."
                )
        else:
            messagebox.showinfo(
                "Done",
                f"Encrypted file saved at:\n{result_path}\n\n"
                f"The original file was NOT deleted.",
            )

        self._refresh_log()

    def _on_decrypt(self) -> None:
        """
        Open a file dialog, decrypt the selected .vault file, then offer to
        securely delete the encrypted file now that plaintext is recovered.
        """
        src = filedialog.askopenfilename(
            title="Select file to decrypt",
            filetypes=[
                ("SecureVault files", f"*{ENCRYPTED_FILE_EXTENSION}"),
                ("All files", "*.*"),
            ],
        )
        if not src:
            return

        src_path = Path(src)

        password = self._ask_password("Decryption password")
        if password is None:
            return

        decrypted_ok = False
        result_path  = ""
        try:
            result_path = crypto_engine.decrypt_file(
                src, None, password, self._session.username
            )
            decrypted_ok = True
            _db.log_event(
                "FILE_DECRYPT",
                user_id=self._session.user_id,
                username=self._session.username,
                details=f"output={Path(result_path).name}",
                success=True,
            )
        except PermissionError:
            messagebox.showerror(
                "Decryption Failed",
                "Wrong password or the file has been tampered with.",
            )
        except Exception:
            messagebox.showerror("Decryption Failed", "Could not decrypt the file.")
        finally:
            password = ""  # type: ignore[assignment]

        if not decrypted_ok:
            self._refresh_log()
            return

        # Ask whether to delete the .vault file now that plaintext is recovered
        delete_vault = messagebox.askyesno(
            "Decryption successful",
            f"File decrypted successfully:\n{result_path}\n\n"
            "Do you want to SECURELY DELETE the encrypted .vault file?\n\n"
            "Yes  → .vault is overwritten 3 times then deleted (recommended)\n"
            "No   → .vault file is kept as-is",
        )

        if delete_vault:
            if crypto_engine.secure_delete(src, self._session.username):
                _db.log_event(
                    "FILE_SECURE_DELETE",
                    user_id=self._session.user_id,
                    username=self._session.username,
                    details=f"file={src_path.name}",
                    success=True,
                )
                messagebox.showinfo(
                    "Done",
                    f"Encrypted file securely deleted.\nRecovered file at:\n{result_path}",
                )
            else:
                messagebox.showwarning(
                    "Warning", "Could not securely delete the encrypted file."
                )
        else:
            messagebox.showinfo(
                "Done",
                f"File decrypted at:\n{result_path}\n\n"
                "The .vault file was NOT deleted.",
            )

        self._refresh_log()

    def _ask_password(self, prompt: str) -> Optional[str]:
        """Show a modal dialog to collect a password without echoing it."""
        dialog = _PasswordDialog(self, prompt)
        self.wait_window(dialog)
        return dialog.result

    # ------------------------------------------------------------------
    # Other actions
    # ------------------------------------------------------------------

    def _on_setup_2fa(self) -> None:
        self._app.show_frame(
            TwoFASetupFrame,
            user_id=self._session.user_id,
            username=self._session.username,
        )

    def _open_admin(self) -> None:
        self._app.show_frame(AdminFrame, session=self._session)

    def _on_logout(self) -> None:
        auth.logout(self._session.token, self._session.username)
        self._app.show_frame(LoginFrame)

    # ------------------------------------------------------------------
    # Activity log
    # ------------------------------------------------------------------

    def _refresh_log(self) -> None:
        """Reload the activity log from the database and display it."""
        logs = _db.get_audit_logs(limit=50, user_id=self._session.user_id)
        self._log_text.config(state="normal")
        self._log_text.delete("1.0", "end")
        for entry in logs:
            status = "OK" if entry["success"] else "FAIL"
            line = (
                f"[{entry['timestamp'][:19]}]  "
                f"{entry['action']:<20}  "
                f"[{status}]  "
                f"{entry.get('details') or ''}\n"
            )
            self._log_text.insert("end", line)
        self._log_text.config(state="disabled")
        self._log_text.see("end")

    # ------------------------------------------------------------------
    # Session timeout polling
    # ------------------------------------------------------------------

    def _poll_session(self) -> None:
        """
        Check session validity every 10 seconds.
        Automatically locks the application on timeout.
        """
        validated = auth.validate_session(self._session.token)
        if validated is None:
            messagebox.showwarning(
                "Session Expired",
                "Your session has expired due to inactivity. Please log in again.",
            )
            self._app.show_frame(LoginFrame)
            return

        # Update the token's last_activity (already done in validate_session)
        self._session = validated

        # Show countdown
        from datetime import datetime
        idle = (datetime.utcnow() - self._session.last_activity).total_seconds()
        remaining = max(0, int(SESSION_TIMEOUT_SECONDS - idle))
        self._timer_var.set(f"Session: {remaining}s")

        self.after(10_000, self._poll_session)


# ---------------------------------------------------------------------------
# Password Dialog (modal Toplevel)
# ---------------------------------------------------------------------------

class _PasswordDialog(tk.Toplevel):
    """
    Modal dialog that collects a password without storing it in a widget
    variable beyond the point of use.
    """

    def __init__(self, parent: tk.Widget, prompt: str) -> None:
        super().__init__(parent)
        self.result: Optional[str] = None
        self.title(prompt)
        self.resizable(False, False)
        self.configure(bg=_BG)
        self.grab_set()  # Modal: block parent events
        self._build_ui(prompt)
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)
        self.transient(parent)

    def _build_ui(self, prompt: str) -> None:
        _styled_label(self, prompt, fg=_ACCENT, font=_FONT_H2).pack(pady=(20, 8), padx=20)
        self._pw_var = tk.StringVar()
        entry = _styled_entry(self, show="•", width=30)
        entry.config(textvariable=self._pw_var)
        entry.pack(padx=20, pady=8)
        entry.focus_set()
        entry.bind("<Return>", lambda _e: self._on_ok())

        btn_row = tk.Frame(self, bg=_BG)
        btn_row.pack(pady=(4, 20))
        _styled_button(btn_row, "OK", self._on_ok, width=12).grid(row=0, column=0, padx=6)
        _styled_button(btn_row, "Cancel", self._on_cancel, bg=_SURFACE, fg=_TEXT, width=12).grid(
            row=0, column=1, padx=6
        )

    def _on_ok(self) -> None:
        self.result = self._pw_var.get()
        self._pw_var.set("")
        self.destroy()

    def _on_cancel(self) -> None:
        self._pw_var.set("")
        self.result = None
        self.destroy()


# ---------------------------------------------------------------------------
# Admin Panel
# ---------------------------------------------------------------------------

class AdminFrame(tk.Frame):
    """
    User management screen; only accessible to accounts with 'manage_users'
    permission.  Allows enable/disable of user accounts.
    """

    def __init__(self, master: "App", session: Session) -> None:
        super().__init__(master, bg=_BG)
        self._app     = master
        self._session = session
        self._build_ui()
        self._load_users()

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        header = tk.Frame(self, bg=_SURFACE)
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(1, weight=1)
        _styled_label(header, "Admin Panel", font=_FONT_H2, fg=_ACCENT).grid(
            row=0, column=0, padx=16, pady=10
        )
        _styled_button(
            header,
            "Back to Dashboard",
            lambda: self._app.show_frame(DashboardFrame, session=self._session),
            bg=_SURFACE,
            fg=_TEXT,
            width=18,
        ).grid(row=0, column=2, padx=16)

        # Users table
        cols = ("ID", "Username", "Role", "Active", "Failed Attempts", "Last Login")
        self._tree = ttk.Treeview(self, columns=cols, show="headings", selectmode="browse")
        for col in cols:
            self._tree.heading(col, text=col)
            self._tree.column(col, width=120, anchor="center")
        self._tree.grid(row=1, column=0, sticky="nsew", padx=20, pady=10)

        vsb = ttk.Scrollbar(self, orient="vertical", command=self._tree.yview)
        vsb.grid(row=1, column=1, sticky="ns", pady=10)
        self._tree.configure(yscrollcommand=vsb.set)

        btn_row = tk.Frame(self, bg=_BG)
        btn_row.grid(row=2, column=0, pady=10)
        _styled_button(btn_row, "Enable Selected",  self._enable_user, bg=_SUCCESS, fg="#1e1e2e").grid(row=0, column=0, padx=8)
        _styled_button(btn_row, "Disable Selected", self._disable_user, bg=_DANGER,  fg="#1e1e2e").grid(row=0, column=1, padx=8)
        _styled_button(btn_row, "Refresh",          self._load_users,  bg=_SURFACE, fg=_TEXT).grid(row=0, column=2, padx=8)

        # Full audit log
        _styled_label(self, "Audit Log (all users)", font=_FONT_H2, fg=_ACCENT).grid(
            row=3, column=0, sticky="w", padx=20
        )
        self._audit_text = scrolledtext.ScrolledText(
            self,
            bg=_SURFACE,
            fg=_TEXT,
            font=_FONT_MONO,
            relief="flat",
            state="disabled",
            height=10,
        )
        self._audit_text.grid(row=4, column=0, sticky="ew", padx=20, pady=(4, 20))
        self.rowconfigure(4, weight=1)
        self._load_audit_log()

    def _load_users(self) -> None:
        """Populate the users treeview."""
        for item in self._tree.get_children():
            self._tree.delete(item)
        try:
            users = auth.admin_get_all_users(self._session)
        except PermissionError:
            messagebox.showerror("Access Denied", "You do not have permission to view users.")
            return
        for u in users:
            active = "Yes" if u["is_active"] else "No"
            last_login = (u.get("last_login") or "Never")[:19]
            self._tree.insert(
                "",
                "end",
                iid=str(u["id"]),
                values=(u["id"], u["username"], u["role"], active, u["failed_attempts"], last_login),
            )

    def _selected_username(self) -> Optional[str]:
        sel = self._tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Please select a user.")
            return None
        item = self._tree.item(sel[0])
        return item["values"][1]

    def _enable_user(self) -> None:
        username = self._selected_username()
        if username:
            auth.admin_set_user_active(self._session, username, True)
            self._load_users()

    def _disable_user(self) -> None:
        username = self._selected_username()
        if username:
            if username == self._session.username:
                messagebox.showerror("Error", "You cannot disable your own account.")
                return
            auth.admin_set_user_active(self._session, username, False)
            self._load_users()

    def _load_audit_log(self) -> None:
        """Load the full audit log for the admin view."""
        logs = _db.get_audit_logs(limit=200)
        self._audit_text.config(state="normal")
        self._audit_text.delete("1.0", "end")
        for entry in logs:
            status = "OK" if entry["success"] else "FAIL"
            line = (
                f"[{entry['timestamp'][:19]}]  "
                f"{entry.get('username','?'):<16}  "
                f"{entry['action']:<24}  "
                f"[{status}]  {entry.get('details') or ''}\n"
            )
            self._audit_text.insert("end", line)
        self._audit_text.config(state="disabled")


# ---------------------------------------------------------------------------
# Application root
# ---------------------------------------------------------------------------

class App(tk.Tk):
    """
    Root Tkinter window and frame switcher.
    Manages the active frame and session lifecycle.
    """

    def __init__(self) -> None:
        super().__init__()
        self.title("SecureVault")
        self.geometry("900x650")
        self.minsize(750, 500)
        self.configure(bg=_BG)
        self._apply_ttk_style()
        self._current_frame: Optional[tk.Frame] = None
        self._session: Optional[Session] = None
        self.show_frame(LoginFrame)

    def _apply_ttk_style(self) -> None:
        """Apply dark theme to ttk widgets."""
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview",
                         background=_SURFACE, foreground=_TEXT,
                         fieldbackground=_SURFACE, rowheight=24)
        style.configure("Treeview.Heading",
                         background=_BG, foreground=_ACCENT, font=_FONT_BODY)
        style.map("Treeview", background=[("selected", _ACCENT)],
                  foreground=[("selected", "#1e1e2e")])
        style.configure("TCombobox",
                         fieldbackground=_SURFACE, background=_SURFACE,
                         foreground=_TEXT, selectbackground=_ACCENT)

    def show_frame(self, frame_class: type, **kwargs) -> None:
        """
        Destroy the current frame and instantiate *frame_class* with **kwargs**.
        All frame constructors accept `master` as their first positional arg.
        """
        if self._current_frame is not None:
            self._current_frame.destroy()
        self._current_frame = frame_class(self, **kwargs)
        self._current_frame.pack(fill="both", expand=True)

    def start_session(self, result: AuthResult) -> None:
        """Called after successful authentication; builds a Session and shows the dashboard."""
        session = auth.validate_session(result.session_token)
        if session is None:
            messagebox.showerror("Error", "Session could not be established.")
            self.show_frame(LoginFrame)
            return
        self._session = session
        self.show_frame(DashboardFrame, session=session)
