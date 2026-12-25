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

## Entrega (PDF)

1. Edite o nome do aluno em `scripts/gerar_relatorio_html.py`.
2. `python scripts/gerar_relatorio_html.py`
3. Gere o PDF pelo navegador (Imprimir → PDF) a partir de `entrega/Relatorio_Hardening_Linux.html`, ou use o PDF já gerado em `entrega/`.

Usuário administrativo criado no lab: `adminsec` (sudo). Teste de chave a partir do host:

```powershell
ssh -i keys\adminsec_ed25519 -p 2222 adminsec@127.0.0.1
```