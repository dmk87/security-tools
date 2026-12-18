cat << 'EOF' > /root/check_php_cve.sh
#!/bin/bash

echo "=========================================="
echo " АУДИТ PHP И FASTPANEL (ДЕКАБРЬ 2026 CVE)"
echo " Хост: $(hostname) | Дата: $(date '+%Y-%m-%d %H:%M')"
echo "=========================================="

echo -e "\n[1] ВЕРСИИ PHP, JIT (CVE-2026-150691) И КОДИРОВКИ (CVE-2026-128988):"
for bin in /usr/bin/php* /opt/fphp/bin/php /opt/php*/bin/php; do
  if [ -x "$bin" ] && [[ ! "$bin" =~ (config|ize|dbg|cgi|fpm) ]]; then
    echo " -> $bin"
    $bin -v | head -n 1
    $bin -i 2>/dev/null | grep -E 'opcache\.jit\b|opcache\.jit_buffer_size|default_charset' | sed 's/^/    /'
  fi
done

echo -e "\n[2] СТАТУС JIT В КОНФИГАХ PHP-FPM:"
grep -rnE "^[^;]*opcache\.jit" /etc/php/ /opt/php*/ 2>/dev/null || echo " OK: JIT в конфигах FPM явно не включён"

echo -e "\n[3] ПРОВЕРКА MOD_PHP И ЗАЩИТЫ APACHE (CVE-2026-150630, CVE-2026-151113):"
if apache2ctl -M 2>/dev/null | grep -qi php || httpd -M 2>/dev/null | grep -qi php; then
  echo " ВНИМАНИЕ: mod_php активен!"
  echo " Активные сайты на mod_php:"
  grep -rl "application/x-httpd-php" /etc/apache2/fastpanel2-available/ 2>/dev/null | sed 's/^/    /'
  if grep -rnq "ErrorDocument 400 default" /etc/apache2/ 2>/dev/null; then
    echo " OK: Временный патч 'ErrorDocument 400 default' применён."
  else
    echo " РИСК: Директива 'ErrorDocument 400 default' НЕ найдена!"
  fi
else
  echo " OK: mod_php не активен (уязвимости Apache не угрожают)."
fi

echo -e "\n[4] МАРШРУТИЗАЦИЯ NGINX (КУДА ИДЁТ ТРАФИК САЙТОВ):"
grep -rnE "^\s*proxy_pass|^\s*fastcgi_pass" /etc/nginx/fastpanel2-available/ 2>/dev/null | sed 's/^/    /'

echo -e "\n[5] КОДИРОВКИ MYSQL / MARIADB (CVE-2026-151070):"
if command -v mysql >/dev/null 2>&1; then
  CHARSETS=$(mysql -N -e "SHOW VARIABLES LIKE 'character_set%';" 2>/dev/null)
  if echo "$CHARSETS" | grep -qi "gb18030"; then
    echo " РИСК: Обнаружена уязвимая кодировка gb18030!"
  else
    echo " OK: Кодировки безопасны (gb18030 отсутствует, база: $(echo "$CHARSETS" | awk '/character_set_server/{print $2}'))."
  fi
else
  echo " INFO: Клиент MySQL не найден."
fi

echo -e "\n[6] ОТКРЫТЫЕ ПОРТЫ APACHE И NODE.JS:"
ss -tulpn | grep -E ':(81|300[0-9]|304[0-9])\b' | awk '{print "    " $1, $5, $7}'

echo -e "\n=========================================="
EOF
chmod +x /root/check_php_cve.sh && /root/check_php_cve.sh
