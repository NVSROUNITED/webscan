"""Audit TLS : versions de protocole, certificat, redirection HTTP vers HTTPS."""
from __future__ import annotations

import datetime as dt
import socket
import ssl
import warnings

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec

from ..models import Finding

CAT = "TLS / Certificat"


def _handshake(host: str, port: int, version: ssl.TLSVersion | None, verify: bool, timeout: float = 6.0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        ctx.load_default_certs()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)


def _supports(host, port, version) -> bool | None:
    try:
        _handshake(host, port, version, verify=False)
        return True
    except (ssl.SSLError, ConnectionResetError):
        return False
    except ValueError:
        return None  # version non disponible dans l'OpenSSL local : on ne peut pas conclure
    except OSError:
        return False


def run(ctx) -> list[Finding]:
    out: list[Finding] = []
    host = ctx.host

    # Redirection HTTP -> HTTPS
    try:
        r = ctx.client.get(f"http://{host}/", allow_redirects=False)
        loc = r.headers.get("Location", "")
        if not (300 <= r.status_code < 400 and loc.startswith("https://")):
            sev = "medium" if ctx.is_https else "high"
            out.append(Finding("TLS-NO-REDIRECT", "HTTP ne redirige pas vers HTTPS", sev, CAT,
                               "Le site reste accessible en clair sur le port 80 sans redirection vers HTTPS.",
                               "Rediriger tout le trafic HTTP vers HTTPS (code 301) et activer HSTS.",
                               evidence=f"HTTP {r.status_code} Location: {loc or '(aucune)'}", url=f"http://{host}/"))
    except Exception:
        pass

    if not ctx.is_https:
        out.append(Finding("TLS-NOT-HTTPS", "La cible n'utilise pas HTTPS", "high", CAT,
                           "Les échanges (identifiants, cookies de session) transitent en clair.",
                           "Mettre en place un certificat (Let's Encrypt est gratuit) et servir le site exclusivement en HTTPS."))
        return out

    port = ctx.port
    try:
        ver, cipher, der = _handshake(host, port, None, verify=False)
    except Exception as exc:
        out.append(Finding("TLS-HANDSHAKE", "Échec de la négociation TLS", "high", CAT,
                           "Impossible d'établir une connexion TLS avec le serveur.", "Vérifier la configuration TLS du serveur.",
                           evidence=str(exc)))
        return out

    # Validation de la chaîne et du nom
    try:
        _handshake(host, port, None, verify=True)
    except ssl.SSLCertVerificationError as exc:
        out.append(Finding("TLS-CERT-INVALID", "Certificat non valide pour les navigateurs", "high", CAT,
                           "Le certificat ne passe pas la validation (autosigné, autorité inconnue, chaîne incomplète ou nom ne correspondant pas).",
                           "Installer un certificat émis par une autorité reconnue, avec la chaîne intermédiaire complète, couvrant le nom de domaine.",
                           evidence=exc.verify_message or str(exc)))
    except Exception:
        pass

    cert = x509.load_der_x509_certificate(der)
    now = dt.datetime.now(dt.timezone.utc)
    not_after = cert.not_valid_after_utc
    days = (not_after - now).days
    if days < 0:
        out.append(Finding("TLS-CERT-EXPIRED", "Certificat expiré", "critical", CAT,
                           f"Le certificat a expiré le {not_after:%Y-%m-%d}.", "Renouveler immédiatement le certificat et automatiser le renouvellement."))
    elif days < 21:
        out.append(Finding("TLS-CERT-EXPIRING", "Certificat bientôt expiré", "medium", CAT,
                           f"Le certificat expire dans {days} jours ({not_after:%Y-%m-%d}).", "Renouveler le certificat et automatiser le renouvellement (certbot, ACME)."))

    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        out.append(Finding("TLS-WEAK-KEY", "Clé RSA trop courte", "high", CAT,
                           f"Clé RSA de {key.key_size} bits.", "Utiliser une clé RSA d'au moins 2048 bits ou une clé ECDSA P-256."))
    if isinstance(key, ec.EllipticCurvePublicKey) and key.curve.key_size < 256:
        out.append(Finding("TLS-WEAK-KEY", "Courbe elliptique faible", "medium", CAT,
                           f"Courbe {key.curve.name}.", "Utiliser P-256 ou supérieure."))
    algo = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    if algo in ("md5", "sha1"):
        out.append(Finding("TLS-WEAK-SIG", "Signature de certificat faible", "high", CAT,
                           f"Le certificat est signé avec {algo.upper()}.", "Réémettre le certificat avec SHA-256."))

    for name, version in (("SSLv3", getattr(ssl.TLSVersion, "SSLv3", None)),
                          ("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        if version is None:
            continue
        if _supports(host, port, version):
            out.append(Finding(f"TLS-OLD-{name.replace(' ', '').replace('.', '')}", f"Protocole obsolète {name} accepté", "medium", CAT,
                               f"Le serveur accepte {name}, déprécié (RFC 8996) et vulnérable à plusieurs attaques connues.",
                               "Désactiver SSLv3, TLS 1.0 et TLS 1.1 ; n'autoriser que TLS 1.2 et TLS 1.3.",
                               references=["https://www.rfc-editor.org/rfc/rfc8996"]))
    if _supports(host, port, ssl.TLSVersion.TLSv1_3) is False:
        out.append(Finding("TLS-NO-13", "TLS 1.3 non pris en charge", "info", CAT,
                           "TLS 1.3 offre de meilleures performances et une sécurité accrue.", "Activer TLS 1.3 sur le serveur."))
    if cipher and any(w in cipher[0] for w in ("RC4", "DES", "NULL", "EXPORT", "MD5")):
        out.append(Finding("TLS-WEAK-CIPHER", "Suite de chiffrement faible négociée", "high", CAT,
                           f"Suite négociée par défaut : {cipher[0]}.", "N'autoriser que des suites AEAD modernes (AES-GCM, ChaCha20-Poly1305)."))

    out.append(Finding("TLS-INFO", "Informations TLS", "info", CAT, "Résumé de la connexion TLS négociée.",
                       evidence=f"Protocole : {ver}\nSuite : {cipher[0] if cipher else '?'}\nSujet : {cert.subject.rfc4514_string()}\n"
                                f"Émetteur : {cert.issuer.rfc4514_string()}\nExpire : {not_after:%Y-%m-%d} ({days} j)\nSignature : {algo}"))
    return out
