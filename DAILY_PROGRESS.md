# Fortify — Daily Progress Log

## Day 1 — Fatima (Frontend & UI/UX)
**Date:** November 21, 2026

### What was developed
- Set up the base VS Code project structure (`E:\fortify`).
- Initialized the frontend with HTML, Tailwind CSS (custom lavender/purple theme), custom CSS, and base JavaScript.
- Built the core application layout featuring the sidebar navigation (Dashboard, New Security Test, Testing History, Account Settings, Logout) and top header.

### Files created
- `frontend/index.html`
- `frontend/css/style.css`
- `frontend/js/main.js`
- `DAILY_PROGRESS.md`

### How it works
- `index.html` loads Tailwind CSS via CDN with custom theme colors (`#47034E`, `#5D0565`, `#7E3285`, `#9F5EA5`, `#E0B6E4`).
- `main.js` handles active state switching for sidebar navigation links and includes a placeholder click handler for the Logout button.
- `style.css` defines CSS variables for the color palette and custom scrollbar styling.

### What is still incomplete
- Individual page contents (Registration, Login, Dashboard widgets, Security Test form, Findings, etc.) will be built on Day 4 and onward.
- Navigation links and Logout are currently placeholders until backend APIs are ready.

### Next steps for Maimoona (Day 2)
- Set up the Python environment.
- Create the `scanner/` folder inside `fortify/` (alongside `frontend/`).
- Install `requests` and `beautifulsoup4`, and begin working on URL validation and HTTP requests.