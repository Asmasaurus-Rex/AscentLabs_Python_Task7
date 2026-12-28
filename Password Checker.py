import string
import secrets

common_passwords = [
    "password", "123456", "12345678",
    "qwerty", "admin", "letmein", "welcome"
]

def check_strength(password):
    score = 0

    if len(password) >= 8:
        score += 20
    if len(password) >= 12:
        score += 15
    if len(password) >= 16:
        score += 15

    if any(char.islower() for char in password):
        score += 10
    if any(char.isupper() for char in password):
        score += 10
    if any(char.isdigit() for char in password):
        score += 10
    if any(char in string.punctuation for char in password):
        score += 10

    if password.lower() not in common_passwords:
        score += 10
    else:
        score = 0

    if score >= 80:
        strength = "Strong"
    elif score >= 50:
        strength = "Moderate"
    else:
        strength = "Weak"

    print("\n-PASSWORD REPORT")
    print("Strength:", strength)
    print("Score:", str(score) + "/100")

    if score < 80:
        print("Suggestion: Try a longer password with a mix of character types.")

    if password.lower() in common_passwords:
        print("Warning: This is a commonly used password!")

def generate_password():
    print("PASSWORD GENERATOR")

    try:
        length = int(input("Choose password length (8-64): "))
        if length < 8 or length > 64:
            print("Please choose a length between 8 and 64.")
            return
    except ValueError:
        print("Please enter a valid number!")
        return

    uppercase = input("Include uppercase letters? (yes/no): ").lower()
    lowercase = input("Include lowercase letters? (yes/no): ").lower()
    numbers = input("Include numbers? (yes/no): ").lower()
    symbols = input("Include symbols? (yes/no): ").lower()

    characters = []

    if uppercase == "yes":
        characters.append(string.ascii_uppercase)
    if lowercase == "yes":
        characters.append(string.ascii_lowercase)
    if numbers == "yes":
        characters.append(string.digits)
    if symbols == "yes":
        characters.append(string.punctuation)

    if not characters:
        print("You must select at least one character type!")
        return

    exclude = input("Exclude confusing characters (O, 0, I, l, 1)? (yes/no): ").lower()

    if exclude == "yes":
        confusing = "O0Il1"
        characters = [
            "".join(char for char in group if char not in confusing)
            for group in characters
        ]

    if any(group == "" for group in characters):
        print("One of your selected character groups became empty!")
        return

    password = []

    for group in characters:
        password.append(secrets.choice(group))

    all_characters = "".join(characters)

    while len(password) < length:
        password.append(secrets.choice(all_characters))

    secrets.SystemRandom().shuffle(password)

    generated_password = "".join(password)

    print("\nYour generated password is:", generated_password)
    print("Remember to store it somewhere safe!")

def main():
    print("  PASSWORD SECURITY TOOL")
    while True:
        print("\n1. Check password strength")
        print("2. Generate a secure password")
        print("3. Exit")

        choice = input("\nChoose an option: ")

        if choice == "1":
            password = input("Enter a password to check: ")
            if password == "":
                print("Password cannot be empty!")
            else:
                check_strength(password)

        elif choice == "2":
            generate_password()

        elif choice == "3":
            print("Thank you for using the Password Security Tool!")
            break

        else:
            print("Invalid choice! Please select 1, 2, or 3.")

main()

