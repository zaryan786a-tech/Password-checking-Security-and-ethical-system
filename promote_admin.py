import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "users.db")

print("ADMIN ACCOUNT SETUP")

email = input("Enter your registered email: ").strip()

connection = sqlite3.connect(DATABASE)

cursor = connection.execute(
    "UPDATE users SET role = ? WHERE email = ?",
    ("admin", email)
)

connection.commit()

if cursor.rowcount == 1:
    print("Success! Your account is now an Admin.")
else:
    print("Email not found. Please check your registered email.")

connection.close()