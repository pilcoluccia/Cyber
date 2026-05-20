"""
SecureVault - Application Entry Point
=======================================
Performs startup checks before launching the GUI:

  1. Python version check (3.9+)
  2. Dependency availability check
  3. Secure directory creation
  4. Logging initialisation
  5. First-run admin account creation (interactive)
  6. GUI launch

SSDLC Phase: Deployment & Operations (Phase 6)
"""

import sys
import os


def _check_python_version() -> None:
    """Require Python 3.9 or newer."""
    if sys.version_info < (3, 9):
        print(
            f"[ERROR] Python 3.9+ is required. "
            f"You are running {sys.version_info.major}.{sys.version_info.minor}."
        )
        sys.exit(1)


def _check_dependencies() -> None:
    """
    Verify that all required third-party packages are importable.
    Exits with a helpful message if any are missing so the user knows to run
    `pip install -r requirements.txt` before the GUI tries to load.
    """
    required = {
        "cryptography": "cryptography",
        "bcrypt":        "bcrypt",
        "pyotp":         "pyotp",
        "qrcode":        "qrcode",
        "PIL":           "Pillow",
        "tkinter":       None,  # stdlib – just check it's present
    }
    missing = []
    for module, package in required.items():
        try:
            __import__(module)
        except ImportError:
            missing.append(package or module)

    if missing:
        print("\n[ERROR] Missing dependencies:")
        for pkg in missing:
            print(f"  - {pkg}")
        print("\nRun: pip install -r requirements.txt\n")
        sys.exit(1)


def _setup_logging() -> None:
    """Initialise the security logger so file handlers are ready before GUI."""
    from security_logger import get_logger
    logger = get_logger()
    logger.log_security_event("APP_START", None, "SecureVault starting up")


def _ensure_admin_exists() -> None:
    """
    Check whether any admin account exists.  If not, interactively create one
    on the first run so the application is not deployed with no administrator.
    This runs in the terminal before the GUI opens.
    """
    from database import Database
    from auth import register_user, validate_password
    import getpass

    db = Database()
    users = db.get_all_users()
    admins = [u for u in users if u.get("role") == "admin"]

    if admins:
        return

    print("\n" + "=" * 60)
    print("  SecureVault – First Run Setup")
    print("  No admin account found. Please create one now.")
    print("=" * 60)

    while True:
        username = input("Admin username: ").strip()
        if not username:
            print("[!] Username cannot be empty.")
            continue

        # getpass hides input at the terminal; more secure than input()
        password = getpass.getpass("Admin password: ")
        confirm  = getpass.getpass("Confirm password: ")

        if password != confirm:
            print("[!] Passwords do not match. Try again.")
            continue

        ok, msg = validate_password(password)
        if not ok:
            print(f"[!] {msg}")
            continue

        result = register_user(username, password, role="admin")
        if result.success:
            print(f"\n[+] Admin account '{username}' created successfully.")
            print("    You can now log in via the GUI.\n")
            break
        else:
            print(f"[!] {result.message}")


def main() -> None:
    """
    Application entry point.
    Performs all pre-flight checks, then starts the Tkinter event loop.
    """
    _check_python_version()
    _check_dependencies()
    _setup_logging()
    _ensure_admin_exists()

    # Import GUI only after dependency checks pass
    from gui import App

    app = App()
    # Trap WM_DELETE_WINDOW to ensure clean shutdown logging
    def _on_close():
        from security_logger import get_logger
        get_logger().log_security_event("APP_STOP", None, "SecureVault shutting down")
        app.destroy()

    app.protocol("WM_DELETE_WINDOW", _on_close)
    app.mainloop()


if __name__ == "__main__":
    main()
