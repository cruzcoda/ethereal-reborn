#!/usr/bin/env bash
# ============================================================
#  Ethereal Reborn - Linux launcher
#  Usage:  ./run.sh          start the site (installs if needed)
#          ./run.sh check    verify the installation only
# ============================================================
cd "$(dirname "$0")" || exit 1

echo
echo " ============================================"
echo "  Ethereal Reborn - Setup and Launch"
echo " ============================================"
echo

# ---- [1/4] Locate Python 3.11+ ----
echo "[1/4] Looking for Python..."
PY=""
for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
        if "$cand" -c "import sys; exit(0 if sys.version_info >= (3,11) else 1)" 2>/dev/null; then
            PY="$cand"
            break
        fi
    fi
done
if [ -z "$PY" ]; then
    echo "  Python 3.11 or newer is required but was not found."
    echo "  Install it with your distribution's package manager, e.g.:"
    echo "    sudo apt install python3 python3-venv python3-pip"
    echo "  Then run ./run.sh again."
    exit 1
fi
echo "  OK - $($PY --version 2>&1)"

# ---- [2/4] Private environment + dependencies ----
echo "[2/4] Preparing the private Python environment..."
if [ -x ".venv/bin/python" ]; then
    echo "  OK - already installed, skipping."
else
    echo "  First-time setup: installing dependencies. This may take a minute..."
    "$PY" -m venv .venv || { echo "  Failed to create the environment."; exit 1; }
    .venv/bin/python -m pip install --quiet --upgrade pip
    .venv/bin/python -m pip install --quiet -r requirements.txt \
        || { echo "  Failed to install dependencies. Check your connection."; exit 1; }
    echo "  OK - dependencies installed."
fi

# ---- [3/4] Site files ----
echo "[3/4] Checking the site..."
if [ ! -f "app/main.py" ]; then
    echo "  The app folder containing the site files was not found here."
    echo "  Copy the full Ethereal Reborn folder and try again."
    exit 1
fi
if [ -f "data/ethereal.db" ]; then
    echo "  OK - existing site data found. Your rooms and characters are intact."
else
    echo "  First run: the site will create its database and a default"
    echo "  administrator account - login: admin, password: changeme."
    echo "  Please change that password after your first login!"
fi

# ---- [4/4] Start ----
echo "[4/4] Starting the site..."
echo "  The site will be available at:  http://localhost:8000"
echo "  Press Ctrl+C here to stop the site."
exec .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000