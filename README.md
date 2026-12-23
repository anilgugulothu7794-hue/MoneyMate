# AI-Powered Personal Finance & Expense Tracker

A beginner-friendly Flask + SQLite personal finance web application.

## Features
- Register, login and logout (passwords are hashed)
- Dashboard with monthly income, expenses and balance
- Add, edit and delete transactions
- Category-based expense chart
- Monthly category budgets with spending progress
- Spending insights, unusual-expense flags and a next-month baseline estimate
- User-specific records

## Requirements
- Python 3.10+
- VS Code (recommended)

## Setup (Windows)
1. Extract the ZIP file.
2. Open the extracted `AI_Powered_Personal_Finance_Tracker` folder in VS Code.
3. Open Terminal > New Terminal.
4. Create a virtual environment:

   ```powershell
   python -m venv venv
   ```

5. Activate it:

   ```powershell
   .\venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use Command Prompt and run:
   `venv\\Scripts\\activate.bat`

6. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

7. Set a unique secret key of at least 32 characters. PowerShell example:

   ```powershell
   $env:SECRET_KEY = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
   ```

   Keep the value private and configure it through your hosting provider's environment settings in production. The app refuses to start when it is missing or too short.

8. Start the app:

   ```bash
   python app.py
   ```

9. Open http://127.0.0.1:5000 in your browser and create an account.

## Database
SQLite database `finance.db` is created automatically the first time the app starts.
It is suitable for learning and local development. For a production deployment, configure a managed database and secure secrets.

## Important notes
- The prediction is an explainable baseline average, not a trained high-accuracy forecasting model.
- Unusual-expense detection uses a median/MAD statistical rule and needs at least five expense records.
- This is an educational project. Do not enter real bank credentials or sensitive financial account details.
- Before deployment, set a strong `SECRET_KEY`, disable debug mode, add CSRF protection, input validation, rate limiting and HTTPS.
