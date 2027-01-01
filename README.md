# SENTINEL | Password Security

SENTINEL is a small native desktop app built with Python and PySide6. It has three tools:

1. **Generate a password** using a length from 8 to 64 and your choice of uppercase letters, lowercase letters, numbers and symbols.
2. **Check password strength** using a simple six-point score.
3. **Check for data breaches** using the Have I Been Pwned Pwned Passwords range API.

## Features

- Native desktop window. It does not open a browser.
- Secure password generation with Python's `secrets` module.
- Password input fields are masked by default.
- Passwords entered for checking are cleared from the input after the check starts.
- Passwords are not saved to a file or logged by SENTINEL.
- The breach lookup runs separately so the app window stays responsive.

## Privacy in the breach checker

SENTINEL calculates the SHA-1 hash locally, then sends only the first five characters of that hash to the Pwned Passwords range endpoint. The service returns matching hash suffixes and counts; SENTINEL compares the remaining suffix on the device. The full password and complete hash are not sent.

SHA-1 is used here because it is the format required by this range-lookup API. This does **not** make SHA-1 suitable for storing passwords.

For a personal project demonstration, use a made-up test password rather than a password you currently use for an account.

## Requirements

- Python 3.14 recommended for this setup
- PySide6 6.10 or newer
- requests 2.31 or newer

## Run on macOS

Open Terminal and move into the folder containing `sentinel.py`:

```bash
cd ~/Desktop/Internship/SENTINEL
```

Create a virtual environment and activate it:

```bash
python3.14 -m venv .venv
source .venv/bin/activate
```

Install the dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Run SENTINEL:

```bash
python sentinel.py
```

The app opens as a normal desktop window.

## Notes

- The strength checker is a basic educational heuristic. It checks length and character variety, but it does not measure every aspect of password security.
- A breach match means the password appears in the checked dataset. A result with no match does not prove the password has never been exposed.
- An internet connection is needed only for the breach-check feature.
