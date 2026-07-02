#!/usr/bin/env python3
"""MailSentry — Email Forensics & Phishing Investigation Platform"""

import uvicorn

if __name__ == "__main__":
    uvicorn.run("backend.app:app", host="127.0.0.1", port=8000, reload=False)
