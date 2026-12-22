# Password-checking-Security-and-ethical-system

## GitHub Pages

The static site is published at https://zaryan786a-tech.github.io/Password-checking-Security-and-ethical-system/. It includes the password checker and generator, browser-based encryption and decryption, security awareness guides, and the safety quiz.

GitHub Pages cannot run the Flask server or SQLite database. Registration, login, logout, and the live admin dashboard require the Python app:

```bash
python -m pip install -r requirements.txt
python app.py
```

The Pages encryption tool uses browser-based AES-GCM and is not compatible with ciphertext from the Flask app's Fernet encryption key.
