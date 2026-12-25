# Laboratório – Hardening Linux (Ubuntu 22.04)

Ambiente da atividade prática DevSecOps com [Vagrant](https://www.vagrantup.com/) e VirtualBox.

## Requisitos

- VirtualBox 7.x
- Vagrant 2.4+
- SSH no host (OpenSSH no Windows 10/11)

## Uso

```powershell
cd hardening-linux_lab
vagrant up          # primeira vez pode demorar; se timeout, execute vagrant reload
vagrant ssh
```

- **Rede privada:** `192.168.56.10`
- **SSH encaminhado:** `127.0.0.1:2222`
- **Hostname:** `servidor-hardening`

## Hardening automatizado

```bash
sudo bash /vagrant/scripts/lab-hardening.sh
```

Evidências em `evidencias/evidencias-consolidadas.txt` (arquivo único). Logs grandes em `evidencias/_arquivo/`. Para reunir fragmentos após novo lab: `python scripts/juntar_evidencias.py`.

Chaves SSH de laboratório em `keys/` (não publicar a chave privada).

