"""Contrôles des services réseau exposés : SSH, Telnet et FTP.

Relève la bannière (version) des services, puis vérifie des faiblesses de configuration courantes et
non destructives :
  - SSH    : protocole SSH-1 obsolète, version d'OpenSSH ancienne, algorithmes faibles (si paramiko est installé).
  - Telnet : service en clair exposé (à proscrire).
  - FTP    : connexion anonyme autorisée, bannière sans TLS.

Lectures seules : aucune commande d'écriture, aucun test de mot de passe par force brute. La connexion
anonyme FTP est une simple tentative de session fermée immédiatement, sur une cible autorisée.
paramiko et le module ftplib sont facultatifs ; en leur absence le contrôle se limite à la bannière.
"""
from __future__ import annotations

import re
import socket

from ..models import Finding

CAT = "Services réseau (SSH / Telnet / FTP)"

# Dernières branches OpenSSH connues à la date de cette version de WebScan (information, pas une CVE précise).
OPENSSH_RECENT = (9, 6)


def _grab_banner(host: str, port: int, timeout: float, send: bytes = b"") -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if send:
                try:
                    s.sendall(send)
                except OSError:
                    pass
            data = b""
            try:
                while len(data) < 512:
                    chunk = s.recv(256)
                    if not chunk:
                        break
                    data += chunk
                    if b"\n" in chunk:
                        break
            except OSError:
                pass
            return data.decode("latin-1", "replace").strip()
    except OSError:
        return ""


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _check_ssh(host: str, port: int, banner: str, out: list[Finding], timeout: float) -> None:
    loc = f"Service SSH sur {host}:{port}"
    m = re.search(r"SSH-([\d.]+)-(\S+)", banner)
    proto = m.group(1) if m else ""
    product = m.group(2) if m else banner
    out.append(Finding("SSH-BANNER", "Service SSH détecté", "info", CAT,
                       f"Un service SSH est accessible : {product or 'version inconnue'}.",
                       "Restreindre SSH à un VPN ou à des IP de confiance et désactiver l'authentification par mot de passe.",
                       evidence=banner, location=loc))
    if proto.startswith("1."):
        out.append(Finding("SSH-PROTO1", "SSH protocole 1 accepté", "high", CAT,
                           "Le serveur annonce le protocole SSH-1, cryptographiquement cassé (injection et déchiffrement possibles).",
                           "Imposer uniquement SSH-2 : dans sshd_config, « Protocol 2 » (ou supprimer tout support de SSH-1).",
                           evidence=banner, location=loc))
    mo = re.search(r"OpenSSH[_-](\d+)\.(\d+)", product)
    if mo:
        ver = (int(mo.group(1)), int(mo.group(2)))
        if ver < (7, 0):
            out.append(Finding("SSH-OLD", f"OpenSSH ancien ({mo.group(0)})", "medium", CAT,
                               f"La version annoncée ({mo.group(0)}) est ancienne et a des CVE connues selon les modules activés.",
                               "Mettre à jour OpenSSH vers une version maintenue (apt/dnf upgrade), puis vérifier avec « ssh -V ».",
                               evidence=banner, location=loc))
        elif ver < OPENSSH_RECENT:
            out.append(Finding("SSH-OUTDATED", f"OpenSSH non à jour ({mo.group(0)})", "low", CAT,
                               f"La version {mo.group(0)} n'est pas la plus récente ; appliquez les mises à jour de sécurité.",
                               "Maintenir OpenSSH à jour via le gestionnaire de paquets.",
                               evidence=banner, location=loc))
    _check_ssh_algorithms(host, port, out, timeout, loc)


def _check_ssh_algorithms(host: str, port: int, out: list[Finding], timeout: float, loc: str) -> None:
    try:
        import paramiko  # facultatif
    except Exception:
        return
    weak = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
    weak_ciphers = {"3des-cbc", "arcfour", "arcfour128", "arcfour256", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc"}
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        t = paramiko.Transport(sock)
        t.start_client(timeout=timeout)
        opts = t.get_security_options()
        bad_kex = sorted(set(opts.kex) & weak)
        bad_ciph = sorted(set(opts.ciphers) & weak_ciphers)
        t.close()
        if bad_kex or bad_ciph:
            detail = []
            if bad_kex:
                detail.append("échanges de clés faibles (SHA-1) : " + ", ".join(bad_kex))
            if bad_ciph:
                detail.append("chiffrements faibles (CBC/arcfour/3DES) : " + ", ".join(bad_ciph))
            out.append(Finding("SSH-WEAK-ALGO", "SSH : algorithmes faibles acceptés", "medium", CAT,
                               "Le serveur SSH propose des algorithmes dépréciés qui facilitent les attaques "
                               "cryptographiques (SHA-1, chiffrements en mode CBC, arcfour, 3DES).",
                               "Dans sshd_config, limiter KexAlgorithms, Ciphers et MACs aux algorithmes modernes "
                               "(ex. curve25519-sha256, chacha20-poly1305, aes256-gcm). Voir https://ssh-audit.com/.",
                               evidence="\n".join(detail), location=loc))
    except Exception:
        pass
    finally:
        try:
            if sock:
                sock.close()
        except OSError:
            pass


def _check_telnet(host: str, port: int, banner: str, out: list[Finding]) -> None:
    out.append(Finding("TELNET-OPEN", "Service Telnet exposé", "high", CAT,
                       f"Le port Telnet ({port}) est ouvert sur {host}. Telnet transmet identifiants et commandes "
                       "EN CLAIR : toute personne sur le chemin réseau peut les lire et détourner la session.",
                       "Désactiver Telnet et le remplacer par SSH. Fermer le port 23 au pare-feu.",
                       evidence=banner or "(aucune bannière)", location=f"Service Telnet sur {host}:{port}"))


def _check_ftp(host: str, port: int, banner: str, out: list[Finding], timeout: float) -> None:
    loc = f"Service FTP sur {host}:{port}"
    out.append(Finding("FTP-BANNER", "Service FTP détecté", "low", CAT,
                       f"Un service FTP est accessible : {banner or 'version inconnue'}. Le FTP classique transmet "
                       "les identifiants et les données en clair.",
                       "Préférer SFTP (via SSH) ou FTPS explicite ; restreindre l'accès par IP si le FTP reste nécessaire.",
                       evidence=banner, location=loc))
    # Tentative de connexion anonyme (lecture seule, session fermée immédiatement).
    try:
        from ftplib import FTP, error_perm
    except Exception:
        return
    ftp = FTP()
    try:
        ftp.connect(host, port, timeout=timeout)
        ftp.login("anonymous", "anonymous@example.com")
        welcome = (ftp.getwelcome() or "").strip()
        out.append(Finding("FTP-ANON", "Connexion FTP anonyme autorisée", "high", CAT,
                           "Le serveur FTP accepte la connexion anonyme : n'importe qui peut se connecter sans compte "
                           "et lister/télécharger les fichiers accessibles, parfois en déposer.",
                           "Désactiver l'accès anonyme (anonymous_enable=NO sous vsftpd) ou restreindre strictement ses "
                           "droits et son dossier (cloisonnement chroot, lecture seule).",
                           evidence=welcome or "Connexion anonyme acceptée", location=loc))
    except error_perm:
        pass  # anonyme refusé : bon signe
    except Exception:
        pass
    finally:
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass


def run(ctx) -> list[Finding]:
    host = ctx.host
    timeout = float(ctx.options.get("service_timeout", 4.0))
    # Ports surchargeables (tests) ; 0 désactive le contrôle.
    ssh_port = int(ctx.options.get("ssh_port", 22))
    telnet_port = int(ctx.options.get("telnet_port", 23))
    ftp_port = int(ctx.options.get("ftp_port", 21))
    out: list[Finding] = []

    if ssh_port and _port_open(host, ssh_port, timeout):
        _check_ssh(host, ssh_port, _grab_banner(host, ssh_port, timeout), out, timeout)
    if telnet_port and _port_open(host, telnet_port, timeout):
        _check_telnet(host, telnet_port, _grab_banner(host, telnet_port, timeout), out)
    if ftp_port and _port_open(host, ftp_port, timeout):
        _check_ftp(host, ftp_port, _grab_banner(host, ftp_port, timeout), out, timeout)
    return out
