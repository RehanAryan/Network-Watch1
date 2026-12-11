"""Start Network Watch on the first available local port.

This avoids failing when another Streamlit app is already using port 8501.
Run with the project's virtual-environment Python: python launch.py
"""
from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_PORT = 8501
LAST_PORT = 8599


def find_available_port(start: int = DEFAULT_PORT, end: int = LAST_PORT) -> int:
    """Return the first port that can be bound on the local machine."""
    for port in range(start, end + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError(
        f"No free local port found between {start} and {end}. "
        "Close another local server and try again."
    )


def main() -> int:
    try:
        port = find_available_port()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    url = f"http://localhost:{port}"
    if port == DEFAULT_PORT:
        print(f"Port {DEFAULT_PORT} is available.")
    else:
        print(f"Port {DEFAULT_PORT} is already in use; switching to port {port}.")
    print(f"Starting Network Watch at {url}")
    print("Keep this terminal window open. Press Ctrl+C to stop the dashboard.")

    command = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(ROOT / "app.py"),
        f"--server.port={port}",
        "--server.address=localhost",
        "--server.headless=true",
    ]
    try:
        return subprocess.call(command, cwd=ROOT)
    except KeyboardInterrupt:
        print("\nNetwork Watch stopped.")
        return 0
    except FileNotFoundError:
        print(
            "Could not start Streamlit. Install project requirements with: "
            '".venv\\Scripts\\python.exe" -m pip install -r requirements.txt',
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
