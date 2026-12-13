#!/usr/bin/env bash

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="${CIS_VENV:-$HOME/.venvs/ansible}"

cd "$PROJECT_DIR"

echo "[1/6] Checking system dependencies..."

for command in python3 git ssh scp tar curl aws; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "[ERROR] Missing dependency: $command"
        exit 1
    fi
done

echo "[2/6] Preparing Python virtual environment..."

if [[ ! -x "$VENV/bin/python" ]]; then
    python3 -m venv "$VENV"
else
    echo "[INFO] Existing virtual environment detected"
fi

source "$VENV/bin/activate"

echo "[3/6] Installing Python dependencies..."

python -m pip install -r requirements.txt

echo "[4/6] Installing Ansible collections..."

ansible-galaxy collection install -r requirements.yml

echo "[5/6] Checking Ansible environment..."

ansible --version
ansible-galaxy collection list amazon.aws

echo "[6/6] Checking manual assessment templates..."

python scripts/init_manual_results.py --check

echo "========================================"
echo "[SUCCESS] Bootstrap completed"
echo "========================================"
echo "Project: $PROJECT_DIR"
echo "Virtual environment: $VENV"
echo ""
echo "Activate environment:"
echo "source \"$VENV/bin/activate\""
echo ""
echo "Load WSL helper:"
echo "source \"$PROJECT_DIR/scripts/cis_commands.sh\""
