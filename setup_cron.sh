#!/usr/bin/env bash
# setup_cron.sh — instala el cron job de 07:00 UTC para polymarket-weather
#
# Uso:
#   chmod +x setup_cron.sh
#   ./setup_cron.sh
#
# Para eliminar el cron job:
#   crontab -l | grep -v "polymarket-weather" | crontab -

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="$(command -v python3 || echo python)"
LOG_FILE="$SCRIPT_DIR/signals.log"
CRON_TAG="polymarket-weather"
CRON_LINE="0 7 * * * cd \"$SCRIPT_DIR\" && $PYTHON bot.py --tomorrow --json >> \"$LOG_FILE\" 2>&1  # $CRON_TAG"

# Comprobar que bot.py existe
if [[ ! -f "$SCRIPT_DIR/bot.py" ]]; then
    echo "ERROR: bot.py no encontrado en $SCRIPT_DIR" >&2
    exit 1
fi

# Comprobar que .env existe (con clave privada)
if [[ ! -f "$SCRIPT_DIR/.env" ]]; then
    echo "AVISO: .env no encontrado. Copia .env.example → .env y rellena POLY_PRIVATE_KEY"
    echo "       antes de que el cron ejecute órdenes reales."
fi

# Añadir cron si no existe ya
EXISTING_CRON=$(crontab -l 2>/dev/null || true)
if echo "$EXISTING_CRON" | grep -q "$CRON_TAG"; then
    echo "ℹ  El cron job '$CRON_TAG' ya está instalado."
    echo "   Para actualizarlo, edita con: crontab -e"
else
    (echo "$EXISTING_CRON"; echo "$CRON_LINE") | crontab -
    echo "✓ Cron job instalado:"
    echo "  $CRON_LINE"
    echo ""
    echo "  Se ejecutará todos los días a las 07:00 UTC."
    echo "  Los resultados se guardan en: $LOG_FILE"
fi

echo ""
echo "Cron jobs activos:"
crontab -l 2>/dev/null | grep -v "^#" | grep -v "^$" || echo "(ninguno)"
