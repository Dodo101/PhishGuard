# PhishGuard 🛡️

Rule-based phishing URL analyzer that generates a risk score, explains
red flags, and fetches SSL certificate information via a local Node.js
backend.

------------------------------------------------------------------------

## 🚀 Features

-   Risk score (0--100) + verdict (Low / Medium / High)
-   Reasons list (brand impersonation, suspicious TLD, many subdomains,
    URL tricks, etc.)
-   Domain highlight
-   Risk progress bar
-   SSL info (issuer, validity, days left) via backend API

------------------------------------------------------------------------

## 🧱 Tech Stack

-   Frontend: HTML + CSS + Vanilla JavaScript\
-   Backend: Node.js + Express (TLS certificate fetch)

------------------------------------------------------------------------

## 📁 Project Structure

PhishGuard/ │── index.html\
│── style.css\
│── script.js\
└── backend/\
    │── package.json\
    └── server.js

------------------------------------------------------------------------

## ⚙️ Requirements

-   Node.js (Recommended: LTS version)
-   Modern browser (Chrome / Edge / Firefox)

------------------------------------------------------------------------

## 🖥️ How to Run

### 1️⃣ Start the Backend (SSL API)

Open a terminal inside the `backend` folder:

``` bash
cd backend
npm install
node server.js
```

If successful, you should see:

    SSL API running on http://localhost:5050

⚠️ Keep this terminal open while using the application.

------------------------------------------------------------------------

### 2️⃣ Run the Frontend

Open `index.html` in your browser\
OR use a local development server (recommended).

#### Option A: Direct File Open

Double-click `index.html`.

#### Option B (Recommended): Local Server

From project root:

``` bash
npx serve .
```

Then open the shown URL (usually http://localhost:3000).

------------------------------------------------------------------------

## 🧪 Usage

1.  Enter a domain or URL\
    Example:

    -   google.com\
    -   https://example.com/login

2.  Click **Analyze**

3.  View:

    -   Risk score + verdict\
    -   Reasons (detected red flags)\
    -   Domain\
    -   SSL provider + validity (if backend running)

------------------------------------------------------------------------

## 🔐 Security Notes

-   The phishing detection is heuristic (rule-based).
-   SSL being valid does NOT guarantee a site is safe.
-   This tool is intended for educational and awareness purposes.

------------------------------------------------------------------------

## 🛠 Troubleshooting

### SSL not loading?

Make sure backend is running:

    node server.js

Test API manually:

    http://localhost:5050/api/ssl?host=google.com

------------------------------------------------------------------------

### PowerShell Script Error (Windows)

If npm shows script execution error:

``` powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then retry `npm install`.

------------------------------------------------------------------------

## 📄 License

MIT License
