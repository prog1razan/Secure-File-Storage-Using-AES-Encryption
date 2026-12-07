import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import hashlib
import hmac
import json
import os
import time

USER_FILE = "users.txt"
LOCKOUT_FILE = "lockout.json"

SALT_LEN = 16   # bytes, random per file / per password
NONCE_LEN = 12  # bytes, standard AES-GCM nonce size
KEY_LEN = 32    # bytes -> AES-256

is_dark_mode = True  # default theme mode

# ---------- Crypto ----------
def derive_key(password, salt):
    """Derive a 32-byte key from a password with scrypt."""
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=KEY_LEN)

def encrypt_file(filepath, password):
    """Encrypt a file with AES-256-GCM. Output format: salt + nonce + ciphertext."""
    with open(filepath, "rb") as f:
        data = f.read()
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(derive_key(password, salt)).encrypt(nonce, data, None)
    out_path = filepath + ".enc"
    with open(out_path, "wb") as f:
        f.write(salt + nonce + ciphertext)
    return out_path

def decrypt_file(filepath, password, out_path):
    """Decrypt a file written by encrypt_file into out_path.

    Raises cryptography.exceptions.InvalidTag on a wrong password or a
    modified file, and ValueError if the file is too short to be valid.
    """
    with open(filepath, "rb") as f:
        data = f.read()
    if len(data) < SALT_LEN + NONCE_LEN + 16:  # 16 = GCM tag size
        raise ValueError("File is too short to be an encrypted file.")
    salt = data[:SALT_LEN]
    nonce = data[SALT_LEN:SALT_LEN + NONCE_LEN]
    ciphertext = data[SALT_LEN + NONCE_LEN:]
    decrypted = AESGCM(derive_key(password, salt)).decrypt(nonce, ciphertext, None)
    with open(out_path, "wb") as f:
        f.write(decrypted)
    return out_path

def decrypted_path(path):
    """report.txt.enc -> report_decrypted.txt (only a trailing .enc is removed)."""
    if path.endswith(".enc"):
        path = path[:-len(".enc")]
    base, ext = os.path.splitext(path)
    return f"{base}_decrypted{ext}"

# ---------- Auth ----------
def hash_password(password):
    """Hash a password with scrypt and a random salt. Returns 'salt_hex$hash_hex'."""
    salt = os.urandom(SALT_LEN)
    return f"{salt.hex()}${derive_key(password, salt).hex()}"

def verify_password(password, stored):
    """Check a password against a stored 'salt_hex$hash_hex' value."""
    try:
        salt_hex, hash_hex = stored.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        return False
    return hmac.compare_digest(derive_key(password, salt), expected)

def register_user(username, password):
    """Register a user. Returns "ok", "empty", "invalid" or "exists"."""
    username = username.strip()
    if not username or not password:
        return "empty"
    if ":" in username or "\n" in username or "\n" in password:
        return "invalid"
    if username in _read_users():
        return "exists"
    with open(USER_FILE, "a") as f:
        f.write(f"{username}:{hash_password(password)}\n")
    return "ok"

def _read_users():
    """Return {username: stored_hash}, skipping blank or malformed lines."""
    users = {}
    if not os.path.exists(USER_FILE):
        return users
    with open(USER_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if not line or ":" not in line:
                continue
            user, stored = line.split(":", 1)
            users.setdefault(user, stored)
    return users

def authenticate_user(username, password):
    stored = _read_users().get(username.strip())
    return stored is not None and verify_password(password, stored)

# ---------- Login lockout ----------
def delay_for(fails):
    """Seconds to wait after the given number of consecutive failed logins."""
    if fails < 3:
        return 0
    if fails == 3:
        return 2
    if fails == 4:
        return 5
    if fails < 10:
        return 300    # 5 minutes
    if fails < 15:
        return 600    # 10 minutes
    return 1800       # 30 minutes (maximum)

def load_lockout():
    """Read lockout.json; a missing or corrupted file counts as no failures."""
    try:
        with open(LOCKOUT_FILE, "r") as f:
            state = json.load(f)
        fails, until = state["fails"], state["until"]
        if (isinstance(fails, int) and not isinstance(fails, bool) and fails >= 0
                and isinstance(until, (int, float)) and not isinstance(until, bool)):
            return {"fails": fails, "until": float(until)}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {"fails": 0, "until": 0.0}

def save_lockout(state):
    with open(LOCKOUT_FILE, "w") as f:
        json.dump(state, f)

def check_login(username, password, now=None):
    """Apply the lockout rules around authenticate_user.

    Returns ("ok", 0), ("locked", seconds_left) or ("failed", delay_seconds).
    The counter is reset only by a successful login.
    """
    now = time.time() if now is None else now
    state = load_lockout()
    if now < state["until"]:
        return "locked", int(state["until"] - now + 0.999)
    if authenticate_user(username, password):
        save_lockout({"fails": 0, "until": 0})
        return "ok", 0
    fails = state["fails"] + 1
    delay = delay_for(fails)
    save_lockout({"fails": fails, "until": now + delay})
    return "failed", delay

def format_seconds(seconds):
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes} min {secs} s" if minutes else f"{secs} s"

# ---------- Theme ----------
def apply_style(root, theme):
    style = ttk.Style(root)
    style.theme_use("clam")

    if theme == "dark":
        root.configure(bg="#1e1e1e")
        root.tk_setPalette(background="#1e1e1e", foreground="#ffffff")
        style.configure("TFrame", background="#1e1e1e")
        style.configure("TLabel", background="#1e1e1e", foreground="#ffffff", font=("Segoe UI", 11))
        style.configure("TButton", background="#3a3a3a", foreground="#ffffff", padding=8, font=("Segoe UI", 11))
        style.map("TButton", background=[("active", "#5a5a5a")])
        style.configure("TEntry", fieldbackground="#2c2c2c", foreground="#ffffff", font=("Segoe UI", 11))
    else:
        root.configure(bg="#f0f0f0")
        root.tk_setPalette(background="#f0f0f0", foreground="#000000")
        style.configure("TFrame", background="#f0f0f0")
        style.configure("TLabel", background="#f0f0f0", foreground="#000000", font=("Segoe UI", 11))
        style.configure("TButton", background="#e0e0e0", foreground="#000000", padding=8, font=("Segoe UI", 11))
        style.map("TButton", background=[("active", "#d0d0d0")])
        style.configure("TEntry", fieldbackground="#ffffff", foreground="#000000", font=("Segoe UI", 11))

# ---------- Main App ----------
def main_app(password):
    login_window.destroy()

    root = tk.Tk()
    root.title("AES File Encryptor/Decryptor")
    root.attributes('-fullscreen', True)

    uploaded_file = tk.StringVar()
    theme_button_text = tk.StringVar(value="Switch to Light Mode")

    frame = ttk.Frame(root, padding=40)
    frame.place(relx=0.5, rely=0.5, anchor="center")

    def toggle_theme():
        global is_dark_mode
        is_dark_mode = not is_dark_mode
        theme = "dark" if is_dark_mode else "light"
        theme_button_text.set("Switch to Light Mode" if is_dark_mode else "Switch to Dark Mode")
        apply_style(root, theme)

    def upload_file():
        path = filedialog.askopenfilename()
        if path:
            uploaded_file.set(path)
            messagebox.showinfo("Uploaded", path)

    def encrypt_file_action():
        path = uploaded_file.get()
        if path:
            try:
                out = encrypt_file(path, password)
            except Exception as e:
                messagebox.showerror("Encryption Failed", f"Could not encrypt the file:\n{e}")
                return
            messagebox.showinfo("Encrypted", f"Saved: {out}")
        else:
            messagebox.showwarning("No File", "Please upload a file first.")

    def decrypt_file_action():
        path = uploaded_file.get()
        if path:
            out_path = decrypted_path(path)
            if os.path.exists(out_path) and not messagebox.askyesno(
                    "File Exists", f"{out_path}\nalready exists. Overwrite it?"):
                return
            try:
                out = decrypt_file(path, password, out_path)
            except InvalidTag:
                messagebox.showerror("Decryption Failed", "Wrong password or the file was modified.")
                return
            except Exception as e:
                messagebox.showerror("Decryption Failed", f"Could not decrypt the file:\n{e}")
                return
            messagebox.showinfo("Decrypted", f"Saved: {out}")
        else:
            messagebox.showwarning("No File", "Please upload a file first.")

    ttk.Label(frame, text="Secure Your File!", font=("Segoe UI", 20, "bold")).pack(pady=10)
    ttk.Button(frame, text="Upload File", command=upload_file, width=30).pack(pady=5)
    ttk.Button(frame, text="Encrypt File", command=encrypt_file_action, width=30).pack(pady=5)
    ttk.Button(frame, text="Decrypt File", command=decrypt_file_action, width=30).pack(pady=5)
    ttk.Button(frame, textvariable=theme_button_text, command=toggle_theme, width=30).pack(pady=5)
    ttk.Button(frame, text="Exit", command=root.destroy, width=30).pack(pady=10)

    apply_style(root, "dark" if is_dark_mode else "light")
    root.mainloop()

# ---------- Sign Up ----------
def signup_screen():
    signup = tk.Toplevel()
    signup.title("Sign Up")
    signup.geometry("350x200")
    apply_style(signup, "dark" if is_dark_mode else "light")

    frame = ttk.Frame(signup, padding=20)
    frame.pack(expand=True)

    ttk.Label(frame, text="New Username").pack(pady=5)
    user_entry = ttk.Entry(frame)
    user_entry.pack()

    ttk.Label(frame, text="New Password").pack(pady=5)
    pass_entry = ttk.Entry(frame, show="*")
    pass_entry.pack()

    def register():
        user = user_entry.get()
        pwd = pass_entry.get()
        result = register_user(user, pwd)
        if result == "ok":
            messagebox.showinfo("Success", "Account created.")
            signup.destroy()
        elif result == "empty":
            messagebox.showerror("Error", "Username and password cannot be empty.")
        elif result == "invalid":
            messagebox.showerror("Error", 'Username cannot contain ":".')
        else:
            messagebox.showerror("Error", "Username already exists.")

    ttk.Button(frame, text="Create Account", command=register).pack(pady=10)

# ---------- Login ----------
def login_screen():
    global login_window
    login_window = tk.Tk()
    login_window.title("Login")
    login_window.geometry("350x250")
    apply_style(login_window, "dark" if is_dark_mode else "light")

    frame = ttk.Frame(login_window, padding=20)
    frame.pack(expand=True)

    ttk.Label(frame, text="Username").pack(pady=5)
    user_entry = ttk.Entry(frame)
    user_entry.pack()

    ttk.Label(frame, text="Password").pack(pady=5)
    pass_entry = ttk.Entry(frame, show="*")
    pass_entry.pack()

    def try_login():
        user = user_entry.get()
        pwd = pass_entry.get()
        status, seconds = check_login(user, pwd)
        if status == "ok":
            main_app(pwd)
        elif status == "locked":
            messagebox.showerror("Locked",
                                 f"Too many failed attempts.\nTry again in {format_seconds(seconds)}.")
        elif seconds:
            messagebox.showerror("Login Failed",
                                 f"Invalid credentials.\nPlease wait {format_seconds(seconds)} before trying again.")
        else:
            messagebox.showerror("Login Failed", "Invalid credentials.")

    ttk.Button(frame, text="Login", command=try_login).pack(pady=10)
    ttk.Button(frame, text="Sign Up", command=signup_screen).pack()

    login_window.mainloop()

# ---------- Run ----------
if __name__ == "__main__":
    login_screen()
