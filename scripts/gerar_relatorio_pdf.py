#!/usr/bin/env python3
"""Gera PDF de entrega da prática de hardening (UTF-8)."""
from __future__ import annotations

import textwrap
from pathlib import Path

from fpdf import FPDF

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "evidencias"
OUT = ROOT / "entrega" / "Relatorio_Hardening_Linux.pdf"

NOME_ALUNO = "[PREENCHER: Nome completo do aluno]"


def read_snippet(name: str, max_lines: int = 25) -> str:
    path = EVID / name
    if not path.exists():
        return f"(arquivo não encontrado: {name})"
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(lines[:max_lines])


class ReportPDF(FPDF):
    def footer(self) -> None:
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 10, f"Página {self.page_no()}/{{nb}}", align="C")


def section_title(pdf: ReportPDF, title: str) -> None:
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 7, title)
    pdf.set_font("Helvetica", "", 10)


def body(pdf: ReportPDF, text: str) -> None:
    w = pdf.epw
    for paragraph in text.strip().split("\n\n"):
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(w, 5, paragraph)
        pdf.ln(2)


def evidence_block(pdf: ReportPDF, caption: str, content: str) -> None:
    w = pdf.epw
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(w, 5, caption)
    pdf.set_font("Courier", "", 8)
    pdf.set_fill_color(245, 245, 245)
    for line in content.splitlines():
        line = line.replace("\t", "    ")
        if len(line) > 100:
            for chunk in textwrap.wrap(line, width=100):
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(w, 4, chunk, fill=True)
        else:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(w, 4, line, fill=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.ln(2)


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    pdf = ReportPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 8, "Atividade Pratica: Hardening e Auditoria de Servidores Linux")
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 11)
    body(
        pdf,
        f"Aluno: {NOME_ALUNO}\n"
        "Distribuição: Ubuntu Server 22.04.5 LTS (jammy), kernel 5.15.0-198-generic\n"
        "Repositório local: hardening-linux_lab (Vagrant + VirtualBox)",
    )

    section_title(pdf, "1. Ambiente")
    body(
        pdf,
        "Máquina virtual Servidor-Hardening provisionada com Vagrant (box ubuntu/jammy64), "
        "hostname servidor-hardening, 2 vCPUs, 2 GB RAM, adaptador NAT (SSH encaminhado para "
        "127.0.0.1:2222) e rede privada host-only 192.168.56.10/24 para testes a partir do host. "
        "Snapshot recomendado antes das alterações.",
    )

    section_title(pdf, "2. Inventário inicial")
    body(
        pdf,
        "Serviços em escuta: SSH (22/tcp em 0.0.0.0 e ::), DNS stub local systemd-resolved "
        "(53 em 127.0.0.53), DHCP cliente (68/udp). Processos associados: sshd (pid 843), "
        "systemd-resolved, systemd-networkd. Foram listados ~594 pacotes .deb; identificados "
        "snaps core22, lxd e snapd. Pacote removido: telnet (cliente legado que transmite "
        "credenciais em texto claro e amplia superfície de ataque sem uso em servidor mínimo).",
    )
    evidence_block(pdf, "Evidência: ss -tulpn (trecho)", read_snippet("etapa1-inventario.txt", 15))
    evidence_block(pdf, "Evidência: remoção do telnet", read_snippet("etapa1-remocao-telnet.txt", 10))

    body(
        pdf,
        "Instalações mínimas (Ubuntu Server minimal/core) reduzem pacotes e serviços pré-instalados, "
        "diminuindo portas abertas, vulnerabilidades conhecidas e necessidade de patching, alinhando-se "
        "ao princípio de configurar apenas o necessário.",
    )

    section_title(pdf, "3. Implementações por etapa")
    body(
        pdf,
        "Etapa 2 – SSH: usuário adminsec no grupo sudo; par de chaves Ed25519 em keys/adminsec_ed25519; "
        "sshd_config com PermitRootLogin no, PasswordAuthentication no, MaxAuthTries 3, "
        "AllowUsers adminsec vagrant. Login validado com chave privada (host e guest).\n\n"
        "Etapa 3 – UFW: política default deny incoming, allow outgoing; liberada apenas 22/tcp.\n\n"
        "Etapa 4 – Fail2ban: jail sshd com maxretry=3, findtime=300s, bantime=600s.\n\n"
        "Etapa 5 – unattended-upgrades habilitado; arquivos /etc/apt/apt.conf.d/20auto-upgrades e "
        "50unattended-upgrades; logs em /var/log/unattended-upgrades/.\n\n"
        "Etapa 6 – diretório /srv/dados_confidenciais com dono appuser, chmod 700; arquivo chmod 600; "
        "adminsec não acessa sem permissão (sudo apenas para administração).",
    )
    evidence_block(pdf, "Evidência: sshd_config", read_snippet("etapa2-sshd_config.txt", 12))
    evidence_block(pdf, "Evidência: login SSH adminsec", read_snippet("etapa2-ssh-login-admin.txt", 5))
    evidence_block(pdf, "Evidência: SSH a partir do Windows", read_snippet("etapa2-ssh-do-host-windows.txt", 10))
    evidence_block(pdf, "Evidência: UFW", read_snippet("etapa3-ufw.txt", 15))
    evidence_block(pdf, "Evidência: Fail2ban sshd", read_snippet("etapa4-fail2ban-sshd.txt", 12))
    evidence_block(pdf, "Evidência: unattended-upgrades", read_snippet("etapa5-config.txt", 12))
    evidence_block(pdf, "Evidência: menor privilégio", read_snippet("etapa6-privilegio.txt", 12))

    section_title(pdf, "4. Auditoria Lynis (antes x depois)")
    body(
        pdf,
        "Auditoria inicial (antes do hardening): Hardening Index 59/100 — força: sistema parcialmente endurecido.\n"
        "Auditoria final (após etapas 1–6): Hardening Index 63/100 — ganho de 4 pontos.\n\n"
        "Três recomendações Lynis:\n"
        "1) Instalar fail2ban (DEB-0880) — mitiga força bruta em SSH; IMPLEMENTADA na etapa 4.\n"
        "2) Endurecer SSH (AllowTcpForwarding, MaxSessions, LogLevel VERBOSE) — reduz abuso de túneis e "
        "melhora rastreabilidade; PARCIAL (MaxAuthTries e chaves já aplicados; demais parâmetros não alterados).\n"
        "3) Instalar scanner de integridade/malware (HRDN-7230, ex.: rkhunter) — detecta rootkits; NÃO IMPLEMENTADA "
        "(escopo além do mínimo da atividade).",
    )
    evidence_block(pdf, "Evidência: índice antes", read_snippet("lynis-scores-antes.txt", 5))
    evidence_block(
        pdf,
        "Evidência: índice depois",
        "2026-12-23 00:12:27 Hardening index : [63] [############        ]",
    )

    section_title(pdf, "5. Pesquisa complementar")
    research = """
UFW é front-end simplificado para netfilter; IPTables é a interface tradicional de regras; Nftables é o subsistema moderno que substitui gradualmente iptables, com sintaxe unificada e melhor desempenho. UFW gera regras iptables/nft por baixo.

Chaves SSH eliminam envio de senha na rede, resistem a força bruta offline melhor que senhas fracas e permitem rotação/revogação por chave; combinar com PasswordAuthentication no fecha login por senha.

Fail2ban analisa logs (ex.: auth.log) e bane IPs com muitas falhas; o firewall bloqueia portas/perfil de tráfego, enquanto Fail2ban reage a comportamento abusivo na aplicação.

Atualizações automáticas de segurança reduzem janela de exposição a CVEs corrigidos, principalmente em ambientes sem equipe de patching contínuo.

Menor privilégio: cada conta/processo recebe apenas permissões necessárias à função, limitando impacto de comprometimento.

Lynis e ferramentas similares fornecem linha de base mensurável, priorizam correções e comprovam evolução (Hardening Index).

PAM: pam_pwquality/pam_cracklib (complexidade), pam_tally2/faillock (bloqueio após tentativas), pam_unix (políticas shadow), pam_timestamp (sudo), limits (nproc, core dumps).
"""
    body(pdf, research)

    section_title(pdf, "6. Conclusão")
    body(
        pdf,
        "Foram aplicadas redução de superfície (remoção do telnet), SSH restrito a chaves e usuário "
        "administrativo, firewall UFW deny-by-default, Fail2ban no sshd, atualizações automáticas e "
        "demonstração de ACLs por usuário. O Lynis registrou melhora do índice 59 para 63. Principais "
        "dificuldades: timeout inicial do boot da VM no VirtualBox, permissões da chave privada no "
        "compartilhamento /vagrant (0777) exigindo cópia para ~/.ssh com chmod 600, e auditoria Lynis "
        "demorada. Substituir [PREENCHER] pelo nome do aluno antes da submissão; anexar capturas de tela "
        "dos terminais se o professor exigir formato visual além deste PDF com saídas reais.",
    )

    pdf.output(OUT)
    print(f"PDF gerado: {OUT}")


if __name__ == "__main__":
    main()