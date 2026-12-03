# Patient Portal

A PHP and SQLite patient portal for managing a patient profile, emergency
contact, insurance, personal and family medical history, and current medications.

## Run locally

Requires PHP 8.2 or newer with Argon2id support, PDO SQLite, OpenSSL, and mbstring.
If PHP is on your PATH, open PowerShell in the project folder and run:

```powershell
php -S 127.0.0.1:8080 -t public
```

Open [the portal](http://127.0.0.1:8080), choose **Create an account**, and
register with fictional details. SQLite initializes automatically. Press Ctrl+C
in PowerShell to stop the server.

## Passwords and patient data

- Passwords are hashed with Argon2id. PHP generates a random salt for each
  hash and uses `password_verify()` to check passwords at sign-in.
- Patient records are encrypted at rest with AES-256-GCM. Each save uses a
  fresh nonce, and the authentication tag is checked when the record is read.
- The SQLite database and encryption key are created under `storage/`.
  Keep both to retain access to saved records. Keep them out of Git and use
  `public` as the web root.

## Project scope

This project is intended for local testing with fictional data. It starts with
an empty database. Legacy records were not imported, and appointment scheduling
and prescription management are outside the current implementation.

