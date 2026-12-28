
import random
import string

def check_password(password):
    score = 0

    if len(password) >= 8:
        score += 1
    if any(char.isdigit() for char in password):
        score += 1
    if any(char in string.punctuation for char in password):
        score += 1

    if score == 3:
        print("Password strength: Strong")
    elif score == 2:
        print("Password strength: Moderate")
    else:
        print("Password strength: Weak")


def generate_password():
    try:
        length = int(input("Enter password length: "))

        if length < 1:
            print("Password length must be at least 1!")
            return

    except ValueError:
        print("Please enter a valid number!")
        return

    characters = ""

    uppercase = input("Include uppercase letters? (yes/no): ").lower()
    lowercase = input("Include lowercase letters? (yes/no): ").lower()
    numbers = input("Include numbers? (yes/no): ").lower()
    symbols = input("Include symbols? (yes/no): ").lower()

    if uppercase == "yes":
        characters += string.ascii_uppercase
    if lowercase == "yes":
        characters += string.ascii_lowercase
    if numbers == "yes":
        characters += string.digits
    if symbols == "yes":
        characters += string.punctuation

    if characters == "":
        print("Please select at least one character type!")
        return

    password = ""

    for i in range(length):
        password += random.choice(characters)

    print("Generated password:", password)


while True:
    print("PASSWORD TOOL")
    print("1. Check password strength")
    print("2. Generate password")
    print("3. Exit")

    choice = input("Choose an option: ")

    if choice == "1":
        password = input("Enter your password: ")
        check_password(password)

    elif choice == "2":
        generate_password()

    elif choice == "3":
        print("Goodbye!")
        break

    else:
        print("Invalid choice!")
