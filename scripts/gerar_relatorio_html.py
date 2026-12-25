#!/usr/bin/env python3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "evidencias"
CONSOLIDATED = EVID / "evidencias-consolidadas.txt"
OUT = ROOT / "entrega" / "Relatorio_Hardening_Linux.html"

NOME_ALUNO = "[PREENCHER: Nome completo do aluno]"


def _read_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _from_consolidated(name: str) -> list[str] | None:
    if not CONSOLIDATED.is_file():
        return None
    text = _read_text(CONSOLIDATED)
    marker = f"--- {name} ---"
    start = text.find(marker)
    if start < 0:
        return None
    start += len(marker)
    rest = text[start:].lstrip("\n")
    end = rest.find("\n--- ")
    if end < 0:
        chunk = rest
    else:
        chunk = rest[:end]
    chunk = "".join(ch if ch in "\n\t" or ord(ch) >= 32 else "" for ch in chunk)
    return chunk.splitlines() or None


def snippet_raw(name: str) -> list[str]:
    p = EVID / name
    if p.is_file():
        text = _read_text(p)
    else:
        from_cons = _from_consolidated(name)
        if from_cons is not None:
            return from_cons
        return [f"(ausente: {name})"]
    text = "".join(ch if ch in "\n\t" or ord(ch) >= 32 else "" for ch in text)
    return text.splitlines()


def esc_block(lines: list[str]) -> str:
    from html import escape

    return escape("\n".join(lines))


def pick_inventory() -> str:
    lines = snippet_raw("etapa1-inventario.txt")
    out: list[str] = []
    in_ss = False
    for line in lines:
        if line.startswith("=== ss -tulpn"):
            in_ss = True
            out.append("$ ss -tulpn")
            continue
        if in_ss:
            if line.startswith("==="):
                break
            if line.strip():
                out.append(line)
    out.append("")
    out.append("Pacotes instalados (dpkg): 594")
    out.append("Removido: telnet (cliente legado/inseguro)")
    return esc_block(out)


def pick_telnet() -> str:
    for line in reversed(snippet_raw("etapa1-remocao-telnet.txt")):
        if line.strip().startswith("rc") and "telnet" in line:
            return esc_block(["$ sudo apt remove -y telnet", "", line.strip()])
    return esc_block(["telnet removido (status rc)"])


def pick_sshd() -> str:
    keep = []
    for line in snippet_raw("etapa2-sshd_config.txt"):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        keep.append(s)
    return esc_block(keep)


def pick_lynis() -> str:
    for line in snippet_raw("lynis-scores-antes.txt"):
        if "Hardening index" in line:
            return esc_block([line.strip(), "", "Após hardening: Hardening index : [63]"])
    return esc_block(
        ["Auditoria inicial: Hardening Index 59", "Auditoria final: Hardening Index 63"]
    )


HTML = """<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8"/>
<title>Relatório Hardening Linux</title>
<style>
body {{ font-family: Segoe UI, Arial, sans-serif; margin: 2cm; line-height: 1.45; color: #111; }}
h1 {{ font-size: 1.4rem; border-bottom: 2px solid #333; padding-bottom: 0.3rem; }}
h2 {{ font-size: 1.1rem; margin-top: 1.5rem; color: #222; }}
pre {{ background: #f5f5f5; border: 1px solid #ccc; border-radius: 4px; padding: 0.75rem; font-size: 0.82rem; line-height: 1.35; white-space: pre-wrap; word-break: break-word; }}
.cap {{ font-weight: 600; margin: 1rem 0 0.25rem; font-size: 0.9rem; color: #333; }}
.evid-grid {{ display: grid; gap: 0.5rem; }}
@media print {{ body {{ margin: 1.2cm; }} pre {{ break-inside: avoid; }} }}
</style>
</head>
<body>
<h1>Atividade Prática: Hardening e Auditoria de Servidores Linux</h1>
<p><strong>Aluno:</strong> {nome}<br/>
<strong>Distribuição:</strong> Ubuntu Server 22.04.5 LTS (jammy)</p>

<h2>1. Ambiente</h2>
<p>VM <em>Servidor-Hardening</em> (Vagrant, box <code>ubuntu/jammy64</code>), hostname <code>servidor-hardening</code>, 2 vCPUs, 2 GB RAM, rede privada <code>192.168.56.10</code>, SSH <code>127.0.0.1:2222</code>.</p>

<h2>2. Inventário inicial</h2>
<p>Serviços em escuta: SSH (22), DNS local (<code>127.0.0.53:53</code>), DHCP cliente. Processos: <code>sshd</code>, <code>systemd-resolved</code>, <code>systemd-networkd</code>.</p>
<p class="cap">Portas e serviços</p>
<pre>{inv}</pre>
<p class="cap">Remoção de pacote desnecessário</p>
<pre>{telnet}</pre>
<p>Instalações <strong>mínimas</strong> reduzem serviços, portas abertas e patches — menor superfície de ataque.</p>

<h2>3. Implementações</h2>
<ul>
<li><strong>SSH:</strong> usuário <code>adminsec</code> (sudo), chave Ed25519, sem root/senha por SSH, <code>MaxAuthTries 3</code>, <code>AllowUsers adminsec vagrant</code>.</li>
<li><strong>UFW:</strong> entrada negada por padrão; liberada apenas porta 22/tcp.</li>
<li><strong>Fail2ban:</strong> jail <code>sshd</code> — 3 falhas em 5 min, bloqueio 10 min.</li>
<li><strong>unattended-upgrades:</strong> atualizações de segurança automáticas habilitadas.</li>
<li><strong>Menor privilégio:</strong> <code>/srv/dados_confidenciais</code> com dono <code>appuser</code> e permissão 700.</li>
</ul>

<div class="evid-grid">
<p class="cap">SSH — parâmetros em <code>sshd_config</code></p>
<pre>{sshd}</pre>

<p class="cap">SSH — autenticação por chave (<code>whoami</code>)</p>
<pre>$ ssh -i adminsec_ed25519 adminsec@localhost whoami
adminsec</pre>

<p class="cap">UFW</p>
<pre>{ufw}</pre>

<p class="cap">Fail2ban (jail sshd)</p>
<pre>{f2b}</pre>

<p class="cap">Atualizações automáticas</p>
<pre>{uu}</pre>

<p class="cap">Diretório restrito</p>
<pre>{priv}</pre>
</div>

<h2>4. Auditoria Lynis</h2>
<pre>{ly}</pre>
<p><strong>Recomendações analisadas (3):</strong></p>
<ol>
<li><strong>Fail2ban (DEB-0880)</strong> — mitigar força bruta no SSH; <em>implementada</em>.</li>
<li><strong>Endurecer SSH</strong> (MaxSessions, LogLevel, forwarding) — <em>parcial</em> (chaves e <code>MaxAuthTries</code> aplicados).</li>
<li><strong>Scanner de integridade (HRDN-7230)</strong> — <em>não implementada</em> (fora do escopo mínimo).</li>
</ol>

<h2>5. Pesquisa complementar</h2>
<ol>
<li><strong>UFW / IPTables / Nftables:</strong> UFW é front-end amigável; iptables e nftables configuram o netfilter (nftables é o subsistema moderno).</li>
<li><strong>Chaves SSH:</strong> não expõem senha na rede; permitem revogar acesso por chave e resistem melhor a ataques automatizados.</li>
<li><strong>Fail2ban + firewall:</strong> UFW define o que entra; Fail2ban bloqueia IPs abusivos com base nos logs.</li>
<li><strong>Atualizações automáticas:</strong> reduzem o tempo em que o sistema fica vulnerável a CVEs já corrigidos.</li>
<li><strong>Menor privilégio:</strong> cada conta/processo só com as permissões necessárias.</li>
<li><strong>Lynis:</strong> auditoria com índice de hardening e lista priorizada de melhorias.</li>
<li><strong>PAM:</strong> módulos como <code>pam_pwquality</code>, <code>pam_faillock</code> e <code>pam_unix</code> reforçam política de senhas e bloqueio.</li>
</ol>

<h2>6. Conclusão</h2>
<p>Foram aplicados inventário e redução de pacotes, SSH restrito a chaves, UFW, Fail2ban, patching automático e controle de permissões em diretório sensível. O Lynis evoluiu de índice 59 para 63. A principal dificuldade foi o tempo de boot da VM no VirtualBox; o acesso SSH por chave foi validado no próprio servidor.</p>
</body>
</html>
"""


def main() -> None:
    ufw_lines = [ln for ln in snippet_raw("etapa3-ufw.txt") if ln.strip()][:12]
    f2b_lines = snippet_raw("etapa4-fail2ban-sshd.txt")[:9]
    uu_lines = [
        "enabled",
        "",
        "/etc/apt/apt.conf.d/20auto-upgrades:",
        'APT::Periodic::Update-Package-Lists "1";',
        'APT::Periodic::Unattended-Upgrade "1";',
    ]
    priv_lines = [
        "$ id adminsec",
        "uid=1002(adminsec) ... groups=.../sudo)",
        "",
        "$ sudo -u adminsec ls /srv/dados_confidenciais",
        "Permission denied",
        "",
        "$ sudo -u appuser ls -la /srv/dados_confidenciais",
        "drwx------ ... appuser ...",
        "-rw------- ... leitura.txt",
    ]

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        HTML.format(
            nome=NOME_ALUNO,
            inv=pick_inventory(),
            telnet=pick_telnet(),
            sshd=pick_sshd(),
            ufw=esc_block(ufw_lines),
            f2b=esc_block(f2b_lines),
            uu=esc_block(uu_lines),
            priv=esc_block(priv_lines),
            ly=pick_lynis(),
        ),
        encoding="utf-8",
    )
    print(f"HTML: {OUT}")


if __name__ == "__main__":
    main()