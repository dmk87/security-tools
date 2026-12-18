cat << 'EOF' > /root/patch_php_apache_400.sh
#!/bin/bash

echo "=========================================="
echo " ПРИМЕНЕНИЕ ЗАЩИТЫ APACHE (CVE-2026-151113)"
echo " Хост: $(hostname)"
echo "=========================================="

# 1. Проверяем наличие Apache и активность mod_php
if command -v apache2ctl >/dev/null 2>&1; then
  CTL="apache2ctl"
  SVC="apache2"
  CONF="/etc/apache2/conf-available/security.conf"
  CONF_DIR="/etc/apache2"
elif command -v httpd >/dev/null 2>&1; then
  CTL="httpd"
  SVC="httpd"
  CONF="/etc/httpd/conf.d/security-cve-400.conf"
  CONF_DIR="/etc/httpd"
else
  echo "INFO: Apache не установлен. Патч не требуется."
  exit 0
fi

if ! $CTL -M 2>/dev/null | grep -qi php; then
  echo "OK: mod_php не активен. Вмешательство не требуется."
  exit 0
fi

# 2. Проверяем, не применён ли патч уже
if grep -rnq "ErrorDocument 400 default" "$CONF_DIR" 2>/dev/null; then
  echo "OK: Временный патч 'ErrorDocument 400 default' уже применён."
  exit 0
fi

# 3. Добавляем правило и проверяем синтаксис
echo -e "\n# Временная защита от CVE-2026-151113\nErrorDocument 400 default" >> "$CONF"

if $CTL configtest 2>/dev/null; then
  systemctl reload "$SVC"
  echo "OK: Временный патч 'ErrorDocument 400 default' применён."
else
  # Откатываем изменения при ошибке синтаксиса
  sed -i '/ErrorDocument 400 default/d' "$CONF"
  sed -i '/Временная защита от CVE-2026-151113/d' "$CONF"
  echo "ОШИБКА: Проверка синтаксиса не пройдена, изменения отменены."
  exit 1
fi
EOF
chmod +x /root/patch_php_apache_400.sh && /root/patch_php_apache_400.sh
