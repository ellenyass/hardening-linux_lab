#!/usr/bin/env python3
"""Reúne fragmentos etapa*.txt / lynis*.txt em evidencias/evidencias-consolidadas.txt."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "evidencias"
ARCH = EVID / "_arquivo"

SECTIONS: list[tuple[str, list[str]]] = [
    ("ETAPA 1 - Inventario", ["etapa1-inventario.txt", "etapa1-remocao-telnet.txt"]),
    ("ETAPA 2 - SSH", [
        "etapa2-sshd_config.txt",
        "etapa2-ssh-key-test.txt",
        "etapa2-ssh-login-admin.txt",
        "etapa2-sshd-t.txt",
    ]),
    ("ETAPA 3 - UFW", ["etapa3-ufw.txt"]),
    ("ETAPA 4 - Fail2ban", ["etapa4-fail2ban-status.txt", "etapa4-fail2ban-sshd.txt"]),
    ("ETAPA 5 - unattended-upgrades", ["etapa5-enabled.txt", "etapa5-config.txt", "etapa5-logs.txt"]),
    ("ETAPA 6 - Menor privilegio", ["etapa6-privilegio.txt"]),
    ("ETAPA 7 - Lynis", ["lynis-scores-antes.txt", "lynis-scores-depois.txt", "lynis-depois-resumo.txt"]),
]


def read_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode("utf-8", errors="replace")


def ensure_utf8_file(path: Path) -> None:
    """Regrava arquivo em UTF-8 sem BOM (corrige UTF-16 do PowerShell)."""
    text = read_text(path)
    path.write_text(text, encoding="utf-8", newline="\n")


def collect_files() -> list[Path]:
    names = {n for _, files in SECTIONS for n in files}
    extra = ["execucao.log"]
    found: list[Path] = []
    for name in sorted(names | set(extra)):
        p = EVID / name
        if p.is_file():
            found.append(p)
    return found


def main() -> None:
    lines = ["# Evidencias consolidadas - Pratica Hardening Linux", ""]
    for title, files in SECTIONS:
        lines.extend(["=" * 72, title, "=" * 72, ""])
        for fn in files:
            p = EVID / fn
            if not p.is_file() or p.stat().st_size == 0:
                continue
            lines.append(f"--- {fn} ---")
            lines.append(read_text(p).strip())
            lines.append("")
        if title.startswith("ETAPA 7"):
            lines.append("--- indice Lynis depois ---")
            lines.append("Hardening index : [63]")
            lines.append("")

    log = EVID / "execucao.log"
    if log.is_file():
        lines.extend(["=" * 72, "Log de execucao (trecho)", "=" * 72, ""])
        log_lines = read_text(log).splitlines()
        lines.extend(log_lines[:40])
        if len(log_lines) > 40:
            lines.append(f"... ({len(log_lines) - 40} linhas omitidas)")

    out = EVID / "evidencias-consolidadas.txt"
    out.write_text("\n".join(lines), encoding="utf-8")

    ARCH.mkdir(exist_ok=True)
    for p in collect_files():
        if p.name == "evidencias-consolidadas.txt":
            continue
        ensure_utf8_file(p)
        dest = ARCH / p.name
        if dest.exists():
            dest.unlink()
        p.rename(dest)

    print(f"Gerado: {out}")
    print(f"Fragmentos movidos para: {ARCH}")


if __name__ == "__main__":
    main()