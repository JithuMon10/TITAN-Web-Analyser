# 🛡️ TITAN-Web Analyser

**Advanced Cybersecurity Desktop Software for Web Application Security Analysis**

![TITAN-Web Analyser](https://img.shields.io/badge/Version-1.0.0-blue)
![Platform](https://img.shields.io/badge/Platform-Windows-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

## ⚠️ AUTHORIZED USE ONLY

This software must only be used with **explicit written consent** from the website owner. Unauthorized testing is prohibited and may be illegal.

## Overview

TITAN-Web Analyser is a professional desktop application designed for authorized security assessment of web applications. It analyzes website structure, client-side behavior, network communication, and identifies security weaknesses.

## Features

- 🌐 **Website Structure Discovery** - URL crawling, link extraction, endpoint detection
- 📝 **Source Code Inspection** - Secret detection, dangerous functions, debug artifacts
- 💻 **Console Analysis** - Log monitoring, sensitive data detection
- 🔗 **Network Analysis** - Security headers, cookie security, third-party tracking
- 📈 **Data Flow Analysis** - JSON/API response inspection, overexposure detection
- ⚠️ **Vulnerability Classification** - Severity levels with remediation guidance
- 📄 **Report Generation** - PDF, HTML, and JSON export
- 🖥️ **Professional UI** - Dark theme, real-time feedback, findings dashboard
- 🔔 **Notifications** - Toast system for analysis events
- ⌨️ **Productivity** - Keyboard shortcuts and detailed finding inspection

## Installation

```bash
# Clone the repository
git clone https://github.com/JithuMon10/TITAN-Web-Analyser.git

# Navigate to project directory
cd TITAN-Web-Analyser

# Install dependencies
npm install

# Start the application
npm start
```

## Building for Windows

```bash
npm run build:win
```

The executable will be created in the `dist/` folder.

## Project Structure

```
TITAN-Web-Analyser/
├── src/
│   ├── main/           # Electron main process
│   ├── renderer/       # UI (HTML/CSS/JS)
│   ├── analysis/       # Security analysis modules
│   └── reports/        # Report generation
├── package.json
└── README.md
```

## Technologies

- **Electron** - Desktop application framework
- **Cheerio** - HTML parsing
- **Esprima** - JavaScript AST parsing
- **PDFKit** - PDF report generation

## Security Notice

This tool is designed for:
- ✅ Authorized penetration testing
- ✅ Security research (with permission)
- ✅ Web application security audits
- ✅ Developer security reviews

**NOT for:**
- ❌ Unauthorized access
- ❌ Exploitation
- ❌ Malicious activities

## License

MIT License - See LICENSE file for details.

## Author

TITAN Security Team

---

*For educational and authorized security assessment purposes only.*
