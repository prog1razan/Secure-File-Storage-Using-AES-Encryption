# 🔐 Secure File Storage Using AES Encryption

Welcome to **Secure File Storage Using AES Encryption** — a project designed to **protect your files** with strong encryption.  
With AES (Advanced Encryption Standard), your files stay **safe, private, and secure** from unauthorized access.  

---

## 📚 Table of Contents

- [🧠 What is AES?](#-what-is-aes)
- [🌍 Where is AES Used?](#-where-is-aes-used)
- [💡 Why Use AES?](#-why-use-aes)
- [⚙️ Project Functions](#-project-functions)
- [🧰 Technologies Used](#-technologies-used)
- [🚀 How It Works](#-how-it-works)
- [📦 Installation](#-installation)
- [▶️ How to Run](#️-how-to-run)
- [🛡️ Security Notes](#️-security-notes)

---

## 🧠 What is AES?

**AES** stands for **Advanced Encryption Standard**.  
It’s a **symmetric encryption** method — meaning it uses the same key to encrypt and decrypt data.  
AES processes data in **blocks of 128 bits**, providing both **security** and **efficiency**.  

---

## 🌍 Where is AES Used?

AES is used in many real-world applications, such as:  
- Messaging apps like WhatsApp and Signal  
- File encryption tools like BitLocker and FileVault  
- Cloud storage platforms like Google Drive and iCloud  
- Wi-Fi security (WPA2/WPA3)  
- VPNs and online banking systems  

---

## 💡 Why Use AES?

- **Very secure:** Considered unbreakable with current technology  
- **Fast and efficient:** Works well even on small devices  
- **Versatile:** Compatible with many systems and devices  
- **Trusted globally:** Used by governments and organizations worldwide  

---

## ⚙️ Project Functions

1. User Interface  
2. User Authentication  
3. File Upload  
4. AES Encryption  
5. Retrieval and Decryption  

---

## 🧰 Technologies Used

- Python  
- Tkinter (GUI)  
- Cryptography (AES-256-GCM)  
- hashlib (scrypt for password hashing and key derivation)  

---

## 🚀 How It Works

1. Login or Register to access the system  
2. Upload a file for encryption  
3. The file is encrypted using AES  
4. The encrypted file is securely stored  
5. Retrieve and decrypt files when needed

---

## 📦 Installation

Requires Python 3.8+.

```bash
pip install cryptography
```

Tkinter ships with Python on Windows and macOS. On Debian/Ubuntu Linux install it with:

```bash
sudo apt install python3-tk
```

---

## ▶️ How to Run

```bash
python SourceC.py
```

1. Click **Sign Up** to create an account, then log in.
2. Click **Upload File** to choose a file.
3. Click **Encrypt File**: the result is saved next to it as `<name>.enc`.
4. To restore it, upload the `.enc` file and click **Decrypt File**: `report.txt.enc` becomes `report_decrypted.txt`.

The app creates `users.txt` and `lockout.json` in the folder it runs from. They are listed in `.gitignore` and must not be committed.

---

## 🛡️ Security Notes

- **AES-256-GCM:** files are encrypted with authenticated encryption, so any change to an encrypted file is detected and decryption fails.
- **Password-derived key:** no key is stored on disk. Each file's key is derived from your login password with **scrypt** and a random 16-byte salt. The encrypted file holds `salt (16 bytes) + nonce (12 bytes) + ciphertext`.
- **Password storage:** passwords are hashed with scrypt and a random salt (`salt$hash` in `users.txt`) and verified in constant time.
- **Login lockout:** after failed logins the app makes you wait: 3rd failure 2 s, 4th 5 s, 5th–9th 5 min, 10th–14th 10 min, 15th and later 30 min. The counter resets only after a successful login. It is stored locally in `lockout.json`, so it slows down guessing in the app but is not a protection against someone with access to your files.

> ⚠️ **If you forget your password, your encrypted files cannot be recovered.** There is no reset or backdoor.
>
> ⚠️ **Files encrypted by the previous version (Fernet + `secret.key`) are NOT compatible** with this version. Decrypt them with the old version before upgrading. Old accounts (SHA-256 hashes) can no longer log in: delete the old `users.txt` and sign up again.

---

### 💖 Built with love by **Razan Alothaim**
