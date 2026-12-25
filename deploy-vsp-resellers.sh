#!/usr/bin/env bash
# VSP RESELLERS bot — one-shot VPS deploy. Run on the VPS as root:
#   bash <(curl -fsSL https://raw.githubusercontent.com/bilalslaoui2098-hub/extrenal/main/deploy-vsp-resellers.sh)
#
# It asks for the BotFather token and your numeric Telegram ID *in this
# terminal only* (never paste them in a chat), installs the bot, its
# dependencies and the systemd service, then starts it.
# Safe to re-run: an already-configured env file is kept as-is.
set -u

cd /tmp || exit 1
rm -rf extrenal-deploy-vsp
git clone --depth 1 -q https://github.com/bilalslaoui2098-hub/extrenal.git extrenal-deploy-vsp || { echo CLONE_FAILED; exit 1; }

APP_DIR=/opt/vesperdash/app
mkdir -p "$APP_DIR"
cp extrenal-deploy-vsp/vesperdash/vsp_resellers_bot.py "$APP_DIR/vsp_resellers_bot.py"
cp extrenal-deploy-vsp/vesperdash/requirements-reseller-bot.txt "$APP_DIR/requirements-reseller-bot.txt"
echo bot-files-copied

# --- python venv + dependencies ---
PY=/opt/vesperdash/venv/bin/python
PIP=/opt/vesperdash/venv/bin/pip
if [ ! -x "$PY" ]; then
  echo "venv missing, creating /opt/vesperdash/venv ..."
  python3 -m venv /opt/vesperdash/venv || { echo VENV_FAILED; exit 1; }
fi
"$PIP" install -q --upgrade pip || true
"$PIP" install -q -r "$APP_DIR/requirements-reseller-bot.txt" || { echo PIP_FAILED; exit 1; }
echo dependencies-installed

# --- systemd service ---
install -m 0644 extrenal-deploy-vsp/vesperdash/vsp-resellers-bot.service /etc/systemd/system/vsp-resellers-bot.service
systemctl daemon-reload
echo service-installed

# --- env file: token + admin ID, asked locally on the VPS ---
ENV=/etc/vesperdash-reseller-bot.env
[ -f "$ENV" ] && cp -a "$ENV" "$ENV.bak-deploy"
touch "$ENV"

# The new bot uses its own database file; an old RESELLER_BOT_DB line would
# point it at the OLD bot's database, so always remove that line.
sed -i '/^RESELLER_BOT_DB=/d' "$ENV"

CUR_TOKEN=$(grep '^RESELLER_BOT_TOKEN=' "$ENV" | cut -d= -f2- || true)
CUR_ADMIN=$(grep '^RESELLER_ADMIN_ID=' "$ENV" | cut -d= -f2- || true)
case "$CUR_TOKEN" in
  *PASTE*|*NEW_BOTFATHER*|"") CUR_TOKEN="" ;;
esac

if [ -n "$CUR_TOKEN" ] && echo "$CUR_ADMIN" | grep -qE '^[0-9]+$'; then
  echo env-kept
else
  echo "----------------------------------------------------------"
  echo "Enter the values below HERE in this terminal only."
  echo "Do NOT paste them in any chat."
  echo "----------------------------------------------------------"
  read -rsp "1) BotFather token for VSP RESELLERS bot: " TOKEN; echo
  read -rp  "2) Your numeric Telegram ID (admin): " ADMIN_ID
  case "$TOKEN" in
    *:*) ;;
    *) echo "BAD_TOKEN_FORMAT (expected like 123456789:AA... )"; exit 1 ;;
  esac
  echo "$ADMIN_ID" | grep -qE '^[0-9]+$' || { echo "BAD_ADMIN_ID (numbers only)"; exit 1; }
  # drop any old token/admin lines, then write fresh ones
  sed -i '/^RESELLER_BOT_TOKEN=/d; /^RESELLER_ADMIN_ID=/d' "$ENV"
  printf 'RESELLER_BOT_TOKEN=%s\nRESELLER_ADMIN_ID=%s\n' "$TOKEN" "$ADMIN_ID" >> "$ENV"
  echo env-written
fi
chown root:root "$ENV" 2>/dev/null || true
chmod 0600 "$ENV"

# --- start (old bot stopped/disabled so the two never run together) ---
systemctl disable --now vesper-reseller-bot 2>/dev/null || true
systemctl enable vsp-resellers-bot 2>/dev/null || true
systemctl restart vsp-resellers-bot
sleep 3
echo "vsp-resellers-bot: $(systemctl is-active vsp-resellers-bot 2>/dev/null || echo ?)"
echo "--- last log lines:"
journalctl -u vsp-resellers-bot -n 15 --no-pager 2>/dev/null || true
echo "DONE"
echo "Open the bot in Telegram and press Start. Logo/description: @BotFather /setuserpic"
