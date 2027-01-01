
from __future__ import annotations

import hashlib
import secrets
import string
import sys

import requests
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)




APP_STYLE = """
QMainWindow, QWidget {
    background: #0f0f0f;
    color: #f5f5f5;
    font-family: -apple-system, BlinkMacSystemFont, "Helvetica Neue", sans-serif;
    font-size: 14px;
}

QFrame#sidebar {
    background: #151515;
    border-right: 1px solid #303030;
}

QFrame#toolRow {
    background: #151515;
    border: 1px solid #303030;
    border-radius: 8px;
}

QLabel#brand {
    color: #00d4aa;
    font-size: 22px;
    font-weight: 700;
}

QLabel#brandSub, QLabel#muted, QLabel#hint {
    color: #a1a1aa;
}

QLabel#pageTitle {
    color: #f5f5f5;
    font-size: 25px;
    font-weight: 650;
}

QLabel#toolTitle {
    color: #f5f5f5;
    font-size: 16px;
    font-weight: 600;
}

QLabel#resultLabel {
    color: #d4d4d8;
    font-size: 14px;
    padding: 8px 0;
}

QLabel#resultLabel[state="success"] {
    color: #00d4aa;
}

QLabel#resultLabel[state="danger"] {
    color: #ff7777;
}

QLabel#resultLabel[state="warning"] {
    color: #f6c76b;
}

QLabel#resultLabel[state="warning"] {
    color: #f6c76b;
}

QPushButton {
    background: #00d4aa;
    color: #06231d;
    border: 1px solid #00d4aa;
    border-radius: 7px;
    padding: 10px 14px;
    font-weight: 600;
}

QPushButton:hover {
    background: #11bd9d;
    border-color: #11bd9d;
}

QPushButton:disabled {
    background: #28564d;
    color: #a6c9c1;
    border-color: #28564d;
}

QPushButton#secondaryButton {
    background: #202020;
    color: #e5e5e5;
    border: 1px solid #3a3a3a;
}

QPushButton#secondaryButton:hover {
    background: #292929;
    border-color: #555555;
}

QPushButton#navButton {
    text-align: left;
    background: transparent;
    color: #b8b8bd;
    border: 1px solid transparent;
    padding: 11px 12px;
    font-weight: 500;
}

QPushButton#navButton:hover {
    background: #202020;
    color: #f5f5f5;
}

QPushButton#navButton[active="true"] {
    background: #1c2b27;
    color: #00d4aa;
    border: 1px solid #29483f;
}

QLineEdit, QSpinBox {
    background: #151515;
    color: #f5f5f5;
    border: 1px solid #3a3a3a;
    border-radius: 6px;
    padding: 10px;
    selection-background-color: #087f68;
}

QLineEdit:focus, QSpinBox:focus {
    border: 1px solid #00d4aa;
}

QCheckBox {
    color: #dedee2;
    spacing: 8px;
}

QCheckBox::indicator {
    width: 16px;
    height: 16px;
}

QCheckBox::indicator:unchecked {
    background: #151515;
    border: 1px solid #555555;
    border-radius: 3px;
}

QCheckBox::indicator:checked {
    background: #00d4aa;
    border: 1px solid #00d4aa;
    border-radius: 3px;
}

QProgressBar {
    background: #262626;
    border: 0;
    border-radius: 4px;
    height: 8px;
    text-align: center;
}

QProgressBar::chunk {
    background: #00d4aa;
    border-radius: 4px;
}

QFrame#separator {
    background: #303030;
    max-height: 1px;
}
"""


# ------------------------ Breach lookup worker ----------------------------

class BreachLookupWorker(QThread):
    """Run the network request away from the UI thread."""

    result_ready = Signal(str, int)

    def __init__(self, password: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.password = password

    def run(self) -> None:
        try:

            full_hash = hashlib.sha1(
                self.password.encode("utf-8")
            ).hexdigest().upper()
            prefix = full_hash[:5]
            suffix_to_find = full_hash[5:]

            response = requests.get(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                headers={
                    "Add-Padding": "true",
                    "User-Agent": "SENTINEL-Password-Checker/1.0",
                },
                timeout=(5, 10),
            )
            response.raise_for_status()

            occurrences = 0
            for row in response.text.splitlines():
                returned_suffix, separator, count_text = row.strip().partition(":")
                if separator and returned_suffix.upper() == suffix_to_find:
                    try:
                        occurrences = int(count_text)
                    except ValueError:
                        occurrences = 0
                    break


            if occurrences > 0:
                self.result_ready.emit("found", occurrences)
            else:
                self.result_ready.emit("not_found", 0)

        except requests.exceptions.RequestException:
            self.result_ready.emit("error", 0)
        finally:

            self.password = ""


# ----------------------------- Main window --------------------------------

class SentinelWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SENTINEL | Password Security")
        self.setMinimumSize(820, 570)
        self.resize(900, 610)

        self.breach_worker: BreachLookupWorker | None = None
        self.page_index: dict[str, int] = {}
        self.nav_buttons: dict[str, QPushButton] = {}

        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)
        self.setCentralWidget(root)

        self.sidebar = self.build_sidebar()
        root_layout.addWidget(self.sidebar)

        self.pages = QStackedWidget()
        self.pages.setContentsMargins(0, 0, 0, 0)
        root_layout.addWidget(self.pages, 1)

        self.add_page("home", self.build_home_page())
        self.add_page("generate", self.build_generator_page())
        self.add_page("strength", self.build_strength_page())
        self.add_page("breach", self.build_breach_page())

        self.show_page("home")

    # ----- Shared UI helpers -----

    def build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(218)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(18, 26, 18, 20)
        layout.setSpacing(8)

        brand = QLabel("SENTINEL")
        brand.setObjectName("brand")
        layout.addWidget(brand)

        brand_sub = QLabel("Password tools")
        brand_sub.setObjectName("brandSub")
        layout.addWidget(brand_sub)

        separator = QFrame()
        separator.setObjectName("separator")
        layout.addWidget(separator)
        layout.addSpacing(14)

        nav_items = [
            ("home", "Overview"),
            ("generate", "Generate password"),
            ("strength", "Check strength"),
            ("breach", "Check breaches"),
        ]

        for key, label in nav_items:
            button = QPushButton(label)
            button.setObjectName("navButton")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda checked=False, page=key: self.show_page(page))
            self.nav_buttons[key] = button
            layout.addWidget(button)

        layout.addStretch(1)

        footer = QLabel("Passwords are not saved by SENTINEL.")
        footer.setObjectName("muted")
        footer.setWordWrap(True)
        footer.setStyleSheet("font-size: 12px;")
        layout.addWidget(footer)
        return sidebar

    def add_page(self, key: str, page: QWidget) -> None:
        self.page_index[key] = self.pages.addWidget(page)

    def show_page(self, key: str) -> None:
        if key not in self.page_index:
            return

        self.pages.setCurrentIndex(self.page_index[key])
        for page_key, button in self.nav_buttons.items():
            button.setProperty("active", page_key == key)
            button.style().unpolish(button)
            button.style().polish(button)

    @staticmethod
    def make_page() -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(34, 32, 34, 30)
        layout.setSpacing(16)
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        return page, layout

    @staticmethod
    def add_heading(layout: QVBoxLayout, title: str, subtitle: str) -> None:
        title_label = QLabel(title)
        title_label.setObjectName("pageTitle")
        layout.addWidget(title_label)

        subtitle_label = QLabel(subtitle)
        subtitle_label.setObjectName("muted")
        subtitle_label.setWordWrap(True)
        layout.addWidget(subtitle_label)
        layout.addSpacing(12)

    @staticmethod
    def make_result_label() -> QLabel:
        label = QLabel("")
        label.setObjectName("resultLabel")
        label.setWordWrap(True)
        label.setMinimumHeight(28)
        return label

    @staticmethod
    def set_result(label: QLabel, text: str, state: str = "") -> None:
        label.setText(text)
        label.setProperty("state", state)
        label.style().unpolish(label)
        label.style().polish(label)

    @staticmethod
    def make_secondary_button(text: str) -> QPushButton:
        button = QPushButton(text)
        button.setObjectName("secondaryButton")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def make_password_input(self, placeholder: str) -> tuple[QWidget, QLineEdit]:
        wrapper = QWidget()
        row = QHBoxLayout(wrapper)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)

        entry = QLineEdit()
        entry.setPlaceholderText(placeholder)
        entry.setEchoMode(QLineEdit.EchoMode.Password)
        entry.setMinimumHeight(42)

        reveal = self.make_secondary_button("Show")
        reveal.setFixedWidth(72)

        def toggle_visibility() -> None:
            hidden = entry.echoMode() == QLineEdit.EchoMode.Password
            entry.setEchoMode(
                QLineEdit.EchoMode.Normal if hidden else QLineEdit.EchoMode.Password
            )
            reveal.setText("Hide" if hidden else "Show")

        reveal.clicked.connect(toggle_visibility)
        row.addWidget(entry, 1)
        row.addWidget(reveal)
        return wrapper, entry

    # ----- Overview page -----

    def build_home_page(self) -> QWidget:
        page, layout = self.make_page()
        self.add_heading(
            layout,
            "Password tools",
            "Choose a task to get started.",
        )

        layout.addWidget(
            self.make_tool_row(
                "Generate a password",
                "Create a random password using the character types you choose.",
                "Open",
                lambda: self.show_page("generate"),
            )
        )
        layout.addWidget(
            self.make_tool_row(
                "Check password strength",
                "Get a quick score based on length and character variety.",
                "Open",
                lambda: self.show_page("strength"),
            )
        )
        layout.addWidget(
            self.make_tool_row(
                "Check for data breaches",
                "See whether a password appears in the Pwned Passwords dataset.",
                "Open",
                lambda: self.show_page("breach"),
            )
        )

        layout.addStretch(1)
        note = QLabel("SENTINEL does not save or log the passwords you enter.")
        note.setObjectName("muted")
        layout.addWidget(note)
        return page

    def make_tool_row(
        self,
        title: str,
        description: str,
        button_text: str,
        callback,
    ) -> QFrame:
        row = QFrame()
        row.setObjectName("toolRow")
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(18, 16, 18, 16)
        row_layout.setSpacing(16)

        copy = QVBoxLayout()
        copy.setSpacing(5)

        title_label = QLabel(title)
        title_label.setObjectName("toolTitle")
        description_label = QLabel(description)
        description_label.setObjectName("muted")
        description_label.setWordWrap(True)

        copy.addWidget(title_label)
        copy.addWidget(description_label)
        row_layout.addLayout(copy, 1)

        open_button = QPushButton(button_text)
        open_button.setFixedWidth(82)
        open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        open_button.clicked.connect(callback)
        row_layout.addWidget(open_button)
        return row

    # ----- Password generator page -----

    def build_generator_page(self) -> QWidget:
        page, layout = self.make_page()
        self.add_heading(
            layout,
            "Generate a password",
            "Choose a length and the character types to include.",
        )

        length_label = QLabel("Password length")
        layout.addWidget(length_label)

        self.length_input = QSpinBox()
        self.length_input.setRange(8, 64)
        self.length_input.setValue(16)
        self.length_input.setFixedWidth(140)
        self.length_input.setMinimumHeight(40)
        layout.addWidget(self.length_input)

        options_label = QLabel("Include")
        layout.addWidget(options_label)

        options_widget = QWidget()
        options_grid = QGridLayout(options_widget)
        options_grid.setContentsMargins(0, 0, 0, 0)
        options_grid.setHorizontalSpacing(28)
        options_grid.setVerticalSpacing(12)

        self.uppercase_check = QCheckBox("Uppercase letters")
        self.lowercase_check = QCheckBox("Lowercase letters")
        self.numbers_check = QCheckBox("Numbers")
        self.symbols_check = QCheckBox("Symbols")

        for checkbox in (
            self.uppercase_check,
            self.lowercase_check,
            self.numbers_check,
            self.symbols_check,
        ):
            checkbox.setChecked(True)

        options_grid.addWidget(self.uppercase_check, 0, 0)
        options_grid.addWidget(self.lowercase_check, 0, 1)
        options_grid.addWidget(self.numbers_check, 1, 0)
        options_grid.addWidget(self.symbols_check, 1, 1)
        layout.addWidget(options_widget)

        layout.addSpacing(8)
        generate_button = QPushButton("Generate password")
        generate_button.setFixedWidth(190)
        generate_button.clicked.connect(self.generate_password)
        layout.addWidget(generate_button)

        result_label = QLabel("Generated password")
        layout.addWidget(result_label)

        self.generated_output = QLineEdit()
        self.generated_output.setReadOnly(True)
        self.generated_output.setPlaceholderText("Your password will appear here")
        self.generated_output.setMinimumHeight(44)
        layout.addWidget(self.generated_output)

        actions = QHBoxLayout()
        self.copy_button = self.make_secondary_button("Copy password")
        self.copy_button.setEnabled(False)
        self.copy_button.clicked.connect(self.copy_generated_password)
        actions.addWidget(self.copy_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.generator_status = self.make_result_label()
        layout.addWidget(self.generator_status)
        layout.addStretch(1)
        return page

    def generate_password(self) -> None:
        groups: list[str] = []
        if self.uppercase_check.isChecked():
            groups.append(string.ascii_uppercase)
        if self.lowercase_check.isChecked():
            groups.append(string.ascii_lowercase)
        if self.numbers_check.isChecked():
            groups.append(string.digits)
        if self.symbols_check.isChecked():
            groups.append(string.punctuation)

        if not groups:
            self.generated_output.clear()
            self.copy_button.setEnabled(False)
            self.set_result(
                self.generator_status,
                "Select at least one character type.",
                "warning",
            )
            return

        length = self.length_input.value()
        characters = "".join(groups)

        # Start with one character from every selected group so each option
        # is represented in the generated result.
        password_chars = [secrets.choice(group) for group in groups]
        while len(password_chars) < length:
            password_chars.append(secrets.choice(characters))

        secrets.SystemRandom().shuffle(password_chars)
        password = "".join(password_chars)

        self.generated_output.setText(password)
        self.copy_button.setEnabled(True)
        self.set_result(self.generator_status, "Password generated.", "success")

    def copy_generated_password(self) -> None:
        password = self.generated_output.text()
        if not password:
            return
        QApplication.clipboard().setText(password)
        self.set_result(self.generator_status, "Copied to clipboard.", "success")

    # ----- Password strength page -----

    def build_strength_page(self) -> QWidget:
        page, layout = self.make_page()
        self.add_heading(
            layout,
            "Check password strength",
            "A quick estimate based on six simple checks.",
        )

        field_label = QLabel("Password")
        layout.addWidget(field_label)
        input_row, self.strength_input = self.make_password_input("Enter a test password")
        layout.addWidget(input_row)

        analyse_button = QPushButton("Analyse password")
        analyse_button.setFixedWidth(190)
        analyse_button.clicked.connect(self.check_strength)
        layout.addWidget(analyse_button)

        self.strength_result = self.make_result_label()
        self.strength_result.setMinimumHeight(36)
        layout.addWidget(self.strength_result)

        self.strength_progress = QProgressBar()
        self.strength_progress.setRange(0, 6)
        self.strength_progress.setValue(0)
        self.strength_progress.setTextVisible(False)
        layout.addWidget(self.strength_progress)

        hint = QLabel(
            "Checks: 8+ characters, 12+ characters, lowercase, uppercase, "
            "numbers and symbols. This is a basic estimate, not a full audit."
        )
        hint.setObjectName("hint")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        layout.addStretch(1)
        return page

    def check_strength(self) -> None:
        password = self.strength_input.text()
        self.strength_input.clear()

        if not password:
            self.strength_progress.setValue(0)
            self.set_result(
                self.strength_result,
                "Enter a test password first.",
                "warning",
            )
            return

        score = 0
        checks = [
            len(password) >= 8,
            len(password) >= 12,
            any(char.islower() for char in password),
            any(char.isupper() for char in password),
            any(char.isdigit() for char in password),
            any(char in string.punctuation for char in password),
        ]
        score = sum(checks)

        if score >= 5:
            strength = "Strong"
            state = "success"
        elif score >= 3:
            strength = "Moderate"
            state = "warning"
        else:
            strength = "Weak"
            state = "danger"

        self.strength_progress.setValue(score)
        self.set_result(
            self.strength_result,
            f"{strength}  ·  Score: {score}/6",
            state,
        )

    # ----- Breach checker page -----

    def build_breach_page(self) -> QWidget:
        page, layout = self.make_page()
        self.add_heading(
            layout,
            "Check for data breaches",
            "Check whether a password appears in the Pwned Passwords dataset.",
        )

        field_label = QLabel("Password to check")
        layout.addWidget(field_label)
        input_row, self.breach_input = self.make_password_input("Enter a test password")
        layout.addWidget(input_row)

        privacy_note = QLabel(
            "Privacy: SENTINEL hashes the password on this device. Only the first "
            "five characters of its SHA-1 hash are sent for the lookup."
        )
        privacy_note.setObjectName("hint")
        privacy_note.setWordWrap(True)
        layout.addWidget(privacy_note)

        self.breach_button = QPushButton("Check for breaches")
        self.breach_button.setFixedWidth(190)
        self.breach_button.clicked.connect(self.start_breach_check)
        layout.addWidget(self.breach_button)

        self.breach_result = self.make_result_label()
        self.breach_result.setMinimumHeight(54)
        layout.addWidget(self.breach_result)

        disclaimer = QLabel(
            "A match means the password appears in that dataset. No match does "
            "not prove it has never been exposed."
        )
        disclaimer.setObjectName("muted")
        disclaimer.setWordWrap(True)
        layout.addWidget(disclaimer)
        layout.addStretch(1)
        return page

    def start_breach_check(self) -> None:
        if self.breach_worker is not None and self.breach_worker.isRunning():
            return

        password = self.breach_input.text()
        self.breach_input.clear()

        if not password:
            self.set_result(
                self.breach_result,
                "Enter a test password first.",
                "warning",
            )
            return

        self.breach_button.setEnabled(False)
        self.set_result(self.breach_result, "Checking the breach dataset…")

        self.breach_worker = BreachLookupWorker(password, self)
        self.breach_worker.result_ready.connect(self.show_breach_result)
        self.breach_worker.finished.connect(self.breach_check_finished)
        self.breach_worker.start()

    def show_breach_result(self, status: str, occurrences: int) -> None:
        if status == "found":
            self.set_result(
                self.breach_result,
                f"Match found. This password appears {occurrences:,} times in "
                "the checked dataset.",
                "danger",
            )
        elif status == "not_found":
            self.set_result(
                self.breach_result,
                "No match found in the checked dataset.",
                "success",
            )
        else:
            self.set_result(
                self.breach_result,
                "Could not reach the breach-check service. Check your connection and try again.",
                "warning",
            )

    def breach_check_finished(self) -> None:
        self.breach_button.setEnabled(True)
        worker = self.breach_worker
        self.breach_worker = None
        if worker is not None:
            worker.deleteLater()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt event name
        if self.breach_worker is not None and self.breach_worker.isRunning():
            self.breach_worker.wait(16000)
        event.accept()


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("SENTINEL")
    app.setStyle("Fusion")
    app.setStyleSheet(APP_STYLE)

    window = SentinelWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
