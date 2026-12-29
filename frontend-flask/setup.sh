#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"
REQUIREMENTS_FILE="${SCRIPT_DIR}/requirement.txt"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: Python 3 is required. Install Python 3.8 or newer and run this script again." >&2
  exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'; then
  echo "Error: Python 3.8 or newer is required." >&2
  exit 1
fi

if [[ ! -f "${REQUIREMENTS_FILE}" ]]; then
  echo "Error: dependency file not found: ${REQUIREMENTS_FILE}" >&2
  exit 1
fi

if ! python3 -m venv "${VENV_DIR}"; then
  echo "Could not create the virtual environment." >&2
  echo "On Debian/Ubuntu, install the venv package with: sudo apt install python3-venv" >&2
  exit 1
fi

"${VENV_DIR}/bin/python" -m pip install --upgrade pip
"${VENV_DIR}/bin/python" -m pip install -r "${REQUIREMENTS_FILE}"

echo
echo "Python dependencies installed in: ${VENV_DIR}"
echo
echo "Before running the app, configure MongoDB Atlas:"
echo "  1. Create/use an Atlas cluster and a database user."
echo "  2. Add your current public IP to the Atlas project's Network Access list."
echo "  3. Set MONGO_URI to the database user's connection URI."
echo "  4. Set SECRET_KEY to a long, random value. Do not commit either value."
echo
echo "Example commands to run in your shell (the URI prompt hides input):"
echo "  read -r -s -p 'MongoDB URI: ' MONGO_URI; printf '\\n'; export MONGO_URI"
echo "  export SECRET_KEY=\"\$(${VENV_DIR}/bin/python -c 'import secrets; print(secrets.token_hex(32))')\""
echo

if [[ -z "${MONGO_URI:-}" ]]; then
  echo "MONGO_URI is not set in this shell."
fi
if [[ -z "${SECRET_KEY:-}" ]]; then
  echo "SECRET_KEY is not set in this shell."
fi

echo
echo "To run the app from this directory after setting both variables:"
echo "  source .venv/bin/activate"
echo "  python app.py"
