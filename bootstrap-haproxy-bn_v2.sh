#!/usr/bin/env bash
#
# bootstrap-haproxy-bn.sh
# ──────────────────────────────────────────────────────────────────────────
# Поднимает балансировщик (BN) на ЧИСТОМ Ubuntu 24.04:
#   • HAProxy (PPA 3.0, с фолбэком на версию из репозитория Ubuntu)
#   • wildcard-сертификат Let's Encrypt через DNS-01 (плагин reg.ru)
#   • re-encryption к бэкенд-нодам с переписыванием Host/SNI
#     (внешнее имя -> БН -> нода, но нода видит своё внутреннее имя и роутит как прежде)
#   • тюнинг ядра, лимиты дескрипторов, ufw, авто-renewal с reload HAProxy
#
# Использование:
#   wget https://<твой-s3>/bootstrap-haproxy-bn.sh
#   sudo bash bootstrap-haproxy-bn.sh
#
# ПРЕДУСЛОВИЕ: в панели reg.ru включи доступ к API и задай API-пароль.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; BLU=$'\e[34m'; RST=$'\e[0m'
info(){ echo "${BLU}==>${RST} $*"; }
ok(){   echo "${GRN} OK${RST} $*"; }
warn(){ echo "${YLW} !!${RST} $*"; }
die(){  echo "${RED}ERR${RST} $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Запусти через sudo или от root."
. /etc/os-release 2>/dev/null || true
[ "${ID:-}" = "ubuntu" ] || warn "Скрипт рассчитан на Ubuntu (у тебя: ${ID:-неизвестно}). Продолжаю."

# ── 1. ОПРОС ───────────────────────────────────────────────────────────────
echo
info "Сбор параметров. Ctrl+C — выйти."
echo

read -rp "Email для Let's Encrypt: " LE_EMAIL
[ -n "$LE_EMAIL" ] || die "Email обязателен."

read -rp "Базовый домен для wildcard (напр. ai-verse.ru): " BASE_DOMAIN
[ -n "$BASE_DOMAIN" ] || die "Домен обязателен."

read -rp "Логин reg.ru: " REGRU_USER
[ -n "$REGRU_USER" ] || die "Логин обязателен."

read -rsp "API-пароль reg.ru (ввод скрыт): " REGRU_PASS; echo
[ -n "$REGRU_PASS" ] || die "Пароль обязателен."

read -rp "Бэкенд-ноды отдают валидный публичный (LE) серт? [Y/n]: " VERIFY_ANS
VERIFY_ANS=${VERIFY_ANS:-Y}
if [[ "$VERIFY_ANS" =~ ^[Yy] ]]; then
  VERIFY_LINE="verify required ca-file /etc/ssl/certs/ca-certificates.crt"
else
  VERIFY_LINE="verify none"
fi

EXT_HOSTS=(); INT_HOSTS=(); NODE_IPS=(); NODE_PORTS=()
echo
info "Добавь хотя бы один сервис (внешнее имя -> нода)."
while true; do
  echo "── сервис #$(( ${#EXT_HOSTS[@]} + 1 )) ──"
  read -rp "  Внешнее имя (куда ходит клиент, напр. bert.${BASE_DOMAIN}): " EH
  read -rp "  IP бэкенд-ноды (напр. 132.243.119.247): " NIP
  read -rp "  Внутреннее имя ноды (Host/SNI для Traefik, напр. model-onnx.${BASE_DOMAIN}): " IH
  read -rp "  Порт ноды [443]: " NP; NP=${NP:-443}
  if [ -z "$EH" ] || [ -z "$NIP" ] || [ -z "$IH" ]; then
    warn "Пустые поля — повтори ввод сервиса."; continue
  fi
  EXT_HOSTS+=("$EH"); NODE_IPS+=("$NIP"); INT_HOSTS+=("$IH"); NODE_PORTS+=("$NP")
  read -rp "Добавить ещё сервис? [y/N]: " MORE
  [[ "${MORE:-N}" =~ ^[Yy] ]] || break
done
[ "${#EXT_HOSTS[@]}" -ge 1 ] || die "Нужен хотя бы один сервис."

echo
info "Проверь:"
echo "  Wildcard-серт: *.${BASE_DOMAIN} (+ ${BASE_DOMAIN})"
for i in "${!EXT_HOSTS[@]}"; do
  echo "  ${EXT_HOSTS[$i]}  ->  ${NODE_IPS[$i]}:${NODE_PORTS[$i]}   (Host/SNI к ноде: ${INT_HOSTS[$i]})"
done
echo "  Проверка серта ноды: ${VERIFY_LINE}"
read -rp "Всё верно, продолжать? [Y/n]: " GO; GO=${GO:-Y}
[[ "$GO" =~ ^[Yy] ]] || die "Отменено."

# ── 2. СИСТЕМА И ПАКЕТЫ ─────────────────────────────────────────────────────
echo
info "Обновление системы и установка базовых пакетов."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get -y upgrade
apt-get install -y software-properties-common curl socat ufw python3-pip ca-certificates

info "Установка HAProxy."
if ! grep -rqs "vbernat/haproxy" /etc/apt/sources.list.d/ 2>/dev/null; then
  add-apt-repository -y ppa:vbernat/haproxy-3.0 || warn "PPA недоступен — поставлю HAProxy из репозитория Ubuntu."
fi
apt-get update -y
apt-get install -y haproxy
ok "HAProxy: $(haproxy -v 2>/dev/null | head -n1)"

info "Установка certbot и плагина reg.ru."
apt-get install -y certbot
python3 -m pip install certbot-dns-regru --break-system-packages
if certbot plugins 2>/dev/null | grep -q 'dns-regru'; then
  ok "Плагин dns-regru виден certbot."
else
  die "certbot не видит плагин dns-regru. Прерываю (проверь установку pip-плагина)."
fi

# ── 3. КРЕДЫ reg.ru ─────────────────────────────────────────────────────────
info "Запись кред reg.ru."
mkdir -p /etc/letsencrypt
cat > /etc/letsencrypt/regru.ini <<EOF
dns_regru_username=${REGRU_USER}
dns_regru_password=${REGRU_PASS}
EOF
chmod 600 /etc/letsencrypt/regru.ini
ok "/etc/letsencrypt/regru.ini (chmod 600)"

# ── 4. WILDCARD-СЕРТ ────────────────────────────────────────────────────────
info "Выпуск wildcard-сертификата (DNS-01, ожидание пропагации до 1200с — reg.ru медленный, реально 10-15 мин)."
certbot certonly \
  --non-interactive --agree-tos -m "${LE_EMAIL}" \
  --authenticator dns-regru \
  --dns-regru-credentials /etc/letsencrypt/regru.ini \
  --dns-regru-propagation-seconds 1200 \
  -d "${BASE_DOMAIN}" -d "*.${BASE_DOMAIN}" \
  || die "Выпуск серта не удался. Проверь: включён ли API в reg.ru, верны ли логин и API-пароль."
ok "Сертификат выпущен."

# ── 5. СБОРКА PEM ДЛЯ HAPROXY ───────────────────────────────────────────────
info "Сборка PEM для HAProxy."
mkdir -p /etc/haproxy/certs && chmod 700 /etc/haproxy/certs
cat "/etc/letsencrypt/live/${BASE_DOMAIN}/fullchain.pem" \
    "/etc/letsencrypt/live/${BASE_DOMAIN}/privkey.pem" \
    > "/etc/haproxy/certs/${BASE_DOMAIN}.pem"
chmod 600 "/etc/haproxy/certs/${BASE_DOMAIN}.pem"
ok "/etc/haproxy/certs/${BASE_DOMAIN}.pem"

# ── 6. DEPLOY-HOOK НА RENEWAL ───────────────────────────────────────────────
info "Хук авто-пересборки PEM + reload HAProxy при обновлении серта."
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/haproxy.sh <<EOF
#!/usr/bin/env bash
cat "/etc/letsencrypt/live/${BASE_DOMAIN}/fullchain.pem" "/etc/letsencrypt/live/${BASE_DOMAIN}/privkey.pem" > "/etc/haproxy/certs/${BASE_DOMAIN}.pem"
chmod 600 "/etc/haproxy/certs/${BASE_DOMAIN}.pem"
systemctl reload haproxy
EOF
chmod +x /etc/letsencrypt/renewal-hooks/deploy/haproxy.sh
systemctl enable --now certbot.timer >/dev/null 2>&1 || true
ok "deploy-hook + certbot.timer."

# ── 7. ГЕНЕРАЦИЯ haproxy.cfg ────────────────────────────────────────────────
info "Генерация /etc/haproxy/haproxy.cfg."
[ -f /etc/haproxy/haproxy.cfg ] && cp -f /etc/haproxy/haproxy.cfg "/etc/haproxy/haproxy.cfg.bak.$(date +%s)"
NCPU=$(nproc)

{
cat <<EOF
global
    log /dev/log local0
    log /dev/log local1 notice
    maxconn 100000
    nbthread ${NCPU}
    user haproxy
    group haproxy
    daemon
    stats socket /run/haproxy/admin.sock mode 660 level admin
    ssl-default-bind-options ssl-min-ver TLSv1.2

defaults
    log     global
    mode    http
    option  httplog
    option  dontlognull
    option  forwardfor
    option  redispatch
    http-reuse safe
    retries 3
    timeout connect      5s
    timeout client       60s
    timeout server       60s
    timeout http-request 10s

frontend https_in
    bind *:80
    bind *:443 ssl crt /etc/haproxy/certs/
    mode http
    http-request redirect scheme https code 301 unless { ssl_fc }
EOF

for i in "${!EXT_HOSTS[@]}"; do
  echo "    use_backend be_${i} if { hdr(host) -i ${EXT_HOSTS[$i]} }"
done
echo "    default_backend be_0"
echo

for i in "${!EXT_HOSTS[@]}"; do
cat <<EOF
backend be_${i}
    mode http
    http-request set-header Host ${INT_HOSTS[$i]}
    option httpchk
    http-check send meth GET uri / hdr host ${INT_HOSTS[$i]}
    http-check expect rstatus ^[234][0-9][0-9]
    server node_${i} ${NODE_IPS[$i]}:${NODE_PORTS[$i]} check check-ssl check-sni ${INT_HOSTS[$i]} ssl sni str(${INT_HOSTS[$i]}) ${VERIFY_LINE}
EOF
echo
done

cat <<EOF
# stats — только localhost; доступ через SSH-туннель:
#   ssh -L 8404:localhost:8404 root@<this-server>  ->  http://localhost:8404/stats
frontend stats
    bind 127.0.0.1:8404
    mode http
    stats enable
    stats uri /stats
    stats refresh 5s
EOF
} > /etc/haproxy/haproxy.cfg
ok "Конфиг записан."

# ── 8. ТЮНИНГ ЯДРА И ЛИМИТЫ ─────────────────────────────────────────────────
info "Sysctl-тюнинг под нагрузку."
cat > /etc/sysctl.d/99-haproxy.conf <<'EOF'
net.core.somaxconn = 65535
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.core.netdev_max_backlog = 65535
fs.file-max = 2097152
EOF
sysctl --system >/dev/null
ok "sysctl применён."

info "Лимит файловых дескрипторов для HAProxy."
mkdir -p /etc/systemd/system/haproxy.service.d
cat > /etc/systemd/system/haproxy.service.d/limits.conf <<'EOF'
[Service]
LimitNOFILE=1048576
EOF
systemctl daemon-reload
ok "limits.conf применён."

# ── 9. FIREWALL ─────────────────────────────────────────────────────────────
info "ufw: 22, 80, 443 (stats 8404 наружу НЕ открываем)."
ufw allow 22/tcp   >/dev/null
ufw allow 80/tcp   >/dev/null
ufw allow 443/tcp  >/dev/null
ufw --force enable >/dev/null
ok "ufw активен."

# ── 10. ВАЛИДАЦИЯ И ЗАПУСК ──────────────────────────────────────────────────
info "Проверка конфига HAProxy."
haproxy -c -f /etc/haproxy/haproxy.cfg || die "Конфиг невалиден — смотри вывод выше."
ok "Конфиг валиден."

info "Проверка портов 80/443 (часто заняты nginx/apache из образа VPS)."
for svc in nginx apache2; do
  if systemctl is-active --quiet "$svc" 2>/dev/null; then
    warn "$svc держит порт — останавливаю и отключаю (на БН он не нужен)."
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
  fi
done
sleep 1
if ss -tlnH 2>/dev/null | awk '{print $4}' | grep -qE ':(80|443)$'; then
  warn "Порт(ы) 80/443 всё ещё заняты другим процессом:"
  ss -tlnp 2>/dev/null | grep -E ':(80|443) ' || true
  die "Освободи порты 80/443 и перезапусти скрипт."
fi
ok "Порты 80/443 свободны."

info "Запуск HAProxy."
systemctl enable haproxy >/dev/null 2>&1 || true
systemctl reset-failed haproxy >/dev/null 2>&1 || true
systemctl restart haproxy
sleep 1
systemctl is-active --quiet haproxy && ok "HAProxy запущен." \
  || die "HAProxy не стартовал. Смотри: journalctl -u haproxy -e"

# ── ФИНАЛ ───────────────────────────────────────────────────────────────────
PUB_IP=$(curl -fsS https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
echo
echo "${GRN}════════════════════════════════════════════════════════════${RST}"
ok "Готово. BN поднят."
echo
echo "Публичный IP этого сервера: ${YLW}${PUB_IP}${RST}"
echo
echo "${BLU}Остался ОДИН ручной шаг — DNS в reg.ru.${RST}"
echo "Заведи A-записи внешних имён на этот IP:"
for i in "${!EXT_HOSTS[@]}"; do
  printf "    %-40s A   %s\n" "${EXT_HOSTS[$i]}" "${PUB_IP}"
done
echo
echo "${BLU}Проверка ДО переключения боевого DNS${RST} (на своей машине):"
echo "    в /etc/hosts добавь:  ${PUB_IP} ${EXT_HOSTS[0]}"
echo "    затем:                curl -I https://${EXT_HOSTS[0]}/"
echo
echo "${BLU}Эксплуатация:${RST}"
echo "    логи:    journalctl -u haproxy -f"
echo "    стата:   ssh -L 8404:localhost:8404 root@${PUB_IP}  ->  http://localhost:8404/stats"
echo "    правка:  отредактируй /etc/haproxy/haproxy.cfg, затем:"
echo "             haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy"
echo "${GRN}════════════════════════════════════════════════════════════${RST}"
