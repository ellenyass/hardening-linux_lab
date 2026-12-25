#!/bin/bash
# Prática Hardening Linux - execução automatizada com evidências em /vagrant/evidencias
set -euo pipefail

EVID="/vagrant/evidencias"
mkdir -p "$EVID"
exec > >(tee -a "$EVID/execucao.log") 2>&1

ADMIN_USER="${ADMIN_USER:-adminsec}"
REPORT_BEFORE="$EVID/lynis-antes.txt"
REPORT_AFTER="$EVID/lynis-depois.txt"

section() { echo ""; echo "========== $1 =========="; }

section "ETAPA 0 - Lynis auditoria inicial (antes do hardening)"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq lynis
sudo lynis audit system --quiet 2>/dev/null || sudo lynis audit system
sudo cp /var/log/lynis.log "$EVID/lynis-log-antes.txt" 2>/dev/null || true
sudo grep -E "Hardening index|Warnings|Suggestions" /var/log/lynis-report.dat > "$EVID/lynis-scores-antes.txt" 2>/dev/null || \
  sudo tail -80 /var/log/lynis.log > "$EVID/lynis-scores-antes.txt"
sudo tail -200 /var/log/lynis.log | tee "$REPORT_BEFORE" || true
sudo grep -E "hardening_index|suggestion|warning" /var/log/lynis-report.dat 2>/dev/null | tee "$EVID/lynis-report-antes.dat" || true

section "ETAPA 1 - Inventário"
{
  echo "=== ss -tulpn ==="
  ss -tulpn
  echo ""
  echo "=== Processos nas portas (ss + ps) ==="
  sudo ss -tulpn
  echo ""
  echo "=== Pacotes grandes/desnecessários candidatos ==="
  dpkg -l | grep -E '^ii' | awk '{print $2}' | grep -E 'telnet|rsh|finger|talk|nis' || echo "(nenhum pacote óbvio legacy)"
  echo ""
  echo "=== snap list ==="
  snap list 2>/dev/null || true
  echo ""
  echo "=== Contagem pacotes ==="
  dpkg -l | grep -c '^ii'
} | tee "$EVID/etapa1-inventario.txt"

section "Remoção pacote: telnet (cliente legado/inseguro)"
if dpkg -l telnet 2>/dev/null | grep -q '^ii'; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get remove -y telnet
else
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y telnet
  sudo DEBIAN_FRONTEND=noninteractive apt-get remove -y telnet
fi
dpkg -l telnet 2>&1 | tee "$EVID/etapa1-remocao-telnet.txt" || true

section "ETAPA 2 - Hardening SSH"
if ! id "$ADMIN_USER" &>/dev/null; then
  sudo adduser --disabled-password --gecos "Administrador hardening" "$ADMIN_USER"
  sudo usermod -aG sudo "$ADMIN_USER"
  echo "$ADMIN_USER ALL=(ALL) NOPASSWD:ALL" | sudo tee "/etc/sudoers.d/$ADMIN_USER"
  sudo chmod 440 "/etc/sudoers.d/$ADMIN_USER"
fi

KEY_DIR="/home/$ADMIN_USER/.ssh"
sudo mkdir -p "$KEY_DIR"
sudo chmod 700 "$KEY_DIR"
if [[ ! -f /vagrant/keys/adminsec_ed25519.pub ]]; then
  mkdir -p /vagrant/keys
  ssh-keygen -t ed25519 -f /vagrant/keys/adminsec_ed25519 -N "" -C "$ADMIN_USER@servidor-hardening"
fi
sudo cp /vagrant/keys/adminsec_ed25519.pub "$KEY_DIR/authorized_keys"
sudo chown -R "$ADMIN_USER:$ADMIN_USER" "$KEY_DIR"
sudo chmod 600 "$KEY_DIR/authorized_keys"

# Teste chave como admin (localhost)
sudo -u "$ADMIN_USER" ssh -o StrictHostKeyChecking=no -i /vagrant/keys/adminsec_ed25519 localhost "echo SSH_KEY_OK" \
  | tee "$EVID/etapa2-ssh-key-test.txt"

sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.$(date +%Y%m%d)
sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo sed -i 's/^#\?MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
if grep -q '^AllowUsers' /etc/ssh/sshd_config; then
  sudo sed -i "s/^AllowUsers.*/AllowUsers $ADMIN_USER vagrant/" /etc/ssh/sshd_config
else
  echo "AllowUsers $ADMIN_USER vagrant" | sudo tee -a /etc/ssh/sshd_config
fi
grep -E 'PermitRootLogin|PasswordAuthentication|MaxAuthTries|AllowUsers' /etc/ssh/sshd_config \
  | tee "$EVID/etapa2-sshd_config.txt"
sudo sshd -t | tee "$EVID/etapa2-sshd-t.txt"
sudo systemctl reload ssh
ssh -o StrictHostKeyChecking=no -i /vagrant/keys/adminsec_ed25519 "${ADMIN_USER}@localhost" "whoami" \
  | tee "$EVID/etapa2-ssh-login-admin.txt"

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
sudo dpkg-reconfigure -f noninteractive unattended-upgrades 2>/dev/null || true
sudo systemctl enable unattended-upgrades
sudo systemctl is-enabled unattended-upgrades | tee "$EVID/etapa5-enabled.txt"
{
  echo "Arquivos de configuração:"
  ls -la /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null
  echo ""
  echo "=== 20auto-upgrades ==="
  cat /etc/apt/apt.conf.d/20auto-upgrades
} | tee "$EVID/etapa5-config.txt"
sudo grep -r unattended /var/log/unattended-upgrades/ 2>/dev/null | tail -20 \
  | tee "$EVID/etapa5-logs.txt" || ls -la /var/log/unattended-upgrades/ | tee "$EVID/etapa5-logs.txt"

section "ETAPA 6 - Menor privilégio"
RESTRICTED="/srv/dados_confidenciais"
sudo mkdir -p "$RESTRICTED"
sudo useradd -m -s /bin/bash appuser 2>/dev/null || true
echo "Conteudo restrito - apenas appuser" | sudo tee "$RESTRICTED/leitura.txt" >/dev/null
sudo chown -R appuser:appuser "$RESTRICTED"
sudo chmod 700 "$RESTRICTED"
sudo chmod 600 "$RESTRICTED/leitura.txt"
{
  echo "=== id admin (sem login root) ==="
  id "$ADMIN_USER"
  echo "=== sudo -n true como admin ==="
  sudo -u "$ADMIN_USER" sudo -n true && echo "sudo OK sem senha (lab)"
  echo "=== ls diretório restrito como admin (deve falhar) ==="
  sudo -u "$ADMIN_USER" ls -la "$RESTRICTED" 2>&1 || true
  echo "=== ls como appuser ==="
  sudo -u appuser ls -la "$RESTRICTED"
} | tee "$EVID/etapa6-privilegio.txt"

section "ETAPA 7 - Lynis auditoria final"
sudo lynis audit system --quiet 2>/dev/null || sudo lynis audit system
sudo cp /var/log/lynis.log "$EVID/lynis-log-depois.txt" 2>/dev/null || true
sudo tail -200 /var/log/lynis.log | tee "$REPORT_AFTER"
sudo grep -E "hardening_index|suggestion|warning" /var/log/lynis-report.dat 2>/dev/null | tee "$EVID/lynis-report-depois.dat" || true
{
  echo "--- ANTES ---"
  cat "$EVID/lynis-scores-antes.txt" 2>/dev/null || head -30 "$REPORT_BEFORE"
  echo "--- DEPOIS ---"
  sudo grep -E "Hardening index|Warning|Suggestion" /var/log/lynis-report.dat 2>/dev/null | tail -20
} | tee "$EVID/etapa7-comparacao.txt"

section "CONCLUÍDO"
echo "Evidências em $EVID"