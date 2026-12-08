
import os
from pathlib import Path
from dotenv import load_dotenv

project_folder = Path(__file__).resolve().parent
env_file = project_folder / ".env"

print("Checking Fortify SMTP configuration...")
print("Project folder:", project_folder)
print(".env file exists:", env_file.is_file())

if env_file.is_file():
    load_dotenv(dotenv_path=env_file, override=True)

settings = [
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USE_TLS",
    "SMTP_USER",
    "SMTP_PASSWORD",
    "SMTP_FROM",
]

print("\nSMTP SETTINGS")
print("-------------------------")

for setting in settings:
    value = os.getenv(setting)
    configured = bool(value and value.strip())

    print(f"{setting}: {'CONFIGURED' if configured else 'MISSING'}")

if all(os.getenv(key, "").strip() for key in settings):
    print("\nAll SMTP settings are configured.")
else:
    print("\nSome SMTP settings are missing. Check your .env file.")
