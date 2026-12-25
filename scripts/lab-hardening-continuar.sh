#!/bin/bash
set -euo pipefail
EVID="/vagrant/evidencias"
ADMIN_USER="adminsec"

section() { echo ""; echo "========== $1 =========="; }

section "ETAPA 2 - validação SSH"
KEY=/home/vagrant/.ssh/admin_lab_key
cp /vagrant/keys/adminsec_ed25519 "$KEY" 2>/dev/null || true
chmod 600 "$KEY"
ssh -o StrictHostKeyChecking=no -i "$KEY" "${ADMIN_USER}@localhost" "whoami" | tee "$EVID/etapa2-ssh-login-admin.txt"

section "ETAPA 3 - UFW"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw
sudo ufw --force reset
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH'
sudo ufw --force enable
sudo ufw status verbose | tee "$EVID/etapa3-ufw.txt"

section "ETAPA 4 - Fail2ban"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban
sudo tee /etc/fail2ban/jail.local >/dev/null <<'EOF'
[DEFAULT]
bantime  = 10m
findtime = 5m
maxretry = 3

[sshd]
enabled = true
port    = ssh
filter  = sshd
logpath = /var/log/auth.log
maxretry = 3
findtime = 300
bantime  = 600
EOF
sudo systemctl enable --now fail2ban
sudo fail2ban-client status | tee "$EVID/etapa4-fail2ban-status.txt"
sudo fail2ban-client status sshd | tee "$EVID/etapa4-fail2ban-sshd.txt"

section "ETAPA 5 - unattended-upgrades"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades
echo 'unattended-upgrades unattended-upgrades/enable_auto_updates boolean true' | sudo debconf-set-selections
sudo dpkg-reconfigure -f noninteractive unattended-upgrades 2>/dev/null || true
sudo systemctl enable unattended-upgrades
sudo systemctl is-enabled unattended-upgrades | tee "$EVID/etapa5-enabled.txt"
{
  echo "Arquivos de configuração:"
  ls -la /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/50unattended-upgrades
  echo ""
  cat /etc/apt/apt.conf.d/20auto-upgrades
} | tee "$EVID/etapa5-config.txt"
ls -la /var/log/unattended-upgrades/ | tee "$EVID/etapa5-logs.txt"

section "ETAPA 6 - Menor privilégio"
RESTRICTED="/srv/dados_confidenciais"
sudo mkdir -p "$RESTRICTED"
sudo useradd -m -s /bin/bash appuser 2>/dev/null || true
echo "Conteudo restrito - apenas appuser" | sudo tee "$RESTRICTED/leitura.txt" >/dev/null
sudo chown -R appuser:appuser "$RESTRICTED"
sudo chmod 700 "$RESTRICTED"
sudo chmod 600 "$RESTRICTED/leitura.txt"
{
  id "$ADMIN_USER"
  sudo -u "$ADMIN_USER" sudo -n true && echo "admin usa sudo, não login root direto"
  sudo -u "$ADMIN_USER" ls -la "$RESTRICTED" 2>&1 || echo "acesso negado ao admin (esperado)"
  sudo -u appuser ls -la "$RESTRICTED"
} | tee "$EVID/etapa6-privilegio.txt"

section "ETAPA 7 - Lynis final"
sudo lynis audit system --quiet 2>/dev/null || sudo lynis audit system
sudo tail -200 /var/log/lynis.log | tee "$EVID/lynis-depois.txt"
sudo grep -E "hardening_index|Tests performed|Hardening index" /var/log/lynis-report.dat 2>/dev/null | tee "$EVID/lynis-scores-depois.txt" || \
  sudo grep -i "hardening" /var/log/lynis.log | tail -20 | tee "$EVID/lynis-scores-depois.txt"
echo "CONCLUÍDO"