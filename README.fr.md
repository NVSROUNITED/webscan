# WebScan

Scanner de sécurité web **non destructif**, avec interface graphique et rapports HTML / JSON / PDF.
Il analyse un site que vous possédez (ou que vous êtes autorisé à tester), classe les problèmes par sévérité et, pour chacun, indique :
- **📍 Où** se trouve exactement le problème (URL, paramètre, cookie, en-tête, port, composant et version) ;
- **comment un attaquant peut en profiter** (scénario concret) ;
- la **correction recommandée** et des **astuces** prêtes à copier (nginx, Apache, PHP, Python, Express…).

> ⚠️ **Usage autorisé uniquement.** Scanner un système sans l'accord de son propriétaire est illégal dans la plupart des pays (en France : art. 323-1 et suivants du Code pénal). L'outil exige une attestation d'autorisation avant chaque scan et l'inscrit dans le rapport. Voir [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

*English: WebScan is a non-destructive web security scanner with a local GUI and HTML/JSON/PDF reports. Only scan systems you own or are explicitly authorized to test.*

## Ce qui est vérifié

| Module | Vérifications |
|---|---|
| En-têtes de sécurité | HSTS, CSP (absente ou permissive), anti-clickjacking, nosniff, Referrer-Policy, Permissions-Policy, divulgation de versions (Server, X-Powered-By…) |
| TLS / certificat | Redirection HTTP→HTTPS, validité de la chaîne et du nom, expiration, taille de clé, signature SHA-1/MD5, SSLv3 / TLS 1.0 / 1.1 acceptés, TLS 1.3, suites faibles |
| Cookies | Attributs Secure, HttpOnly, SameSite (sévérité plus élevée pour les cookies de session) |
| CORS | Origine arbitraire ou `null` reflétée, avec ou sans credentials, joker `*` |
| Fichiers exposés | ~40 chemins sensibles (`.git`, `.env`, dumps SQL, sauvegardes, phpinfo, Actuator, clés…) avec signature de contenu pour éviter les faux positifs, listing de répertoires, pages d'admin, `security.txt`, `robots.txt` (les secrets trouvés sont masqués dans le rapport) |
| Serveur web et version | Identification du serveur (nginx, Apache, IIS, Tomcat, LiteSpeed…), de PHP et d'OpenSSL avec leur version via les en-têtes, les pages d'erreur 404/400 et nmap. Pour chaque version : CVE connues, **composant touché** (ex. mod_proxy, module HTTP/2), **version qui corrige**, version minimale sûre, fin de support et **commandes de mise à jour** par système. Base locale + API NVD du NIST en ligne. Avertit quand une distribution (Ubuntu, Debian…) a pu rétroporter les correctifs |
| SSRF | Paramètres pouvant contenir une URL testés avec des cibles internes inoffensives (métadonnées cloud AWS/Azure/GCP, `file://`, boucle locale) ; URL de rappel hors bande facultative pour les SSRF aveugles |
| Technologies et CVE | Détection (serveur, PHP, WordPress, jQuery, Bootstrap, AngularJS, lodash…) puis correspondance avec la base **OSV.dev** et une table locale de versions vulnérables / en fin de vie |
| Ports | Connexion TCP sur 37 ports courants (bases de données, Redis, RDP, SMB, Docker API…) |
| Configuration | Méthodes HTTP dangereuses, TRACE, pages d'erreur verbeuses / mode debug, contenu mixte, formulaires de mot de passe non sécurisés, scripts tiers |
| Injections (indicateurs) | XSS réfléchi, erreurs SQL, redirection ouverte, **XSS DOM** (analyse statique du JS : source `location`/`referrer`/`cookie` → sink `innerHTML`/`document.write`/`eval`), uniquement en GET avec des valeurs inoffensives |
| CSRF | Formulaires POST qui changent d'état sans jeton anti-CSRF, cookies de session sans `SameSite` (analyse seule, aucun formulaire soumis) |
| Traversée de répertoire / LFI | Paramètres ressemblant à un chemin testés en **lecture seule** (`/etc/passwd`, `win.ini`) avec signature de contenu et comparaison à la réponse normale |
| API | Documentation Swagger/OpenAPI exposée, **introspection GraphQL** activée, endpoints de gestion **Spring Boot Actuator** (`env`, `heapdump`, `mappings`…) accessibles |
| Désérialisation / secrets | Marqueurs d'objets sérialisés (Java `rO0AB`, PHP `O:…`, .NET `__VIEWSTATE`) et **secrets exposés** dans le HTML/JS (clés AWS/Google/Stripe/GitHub, JWT, clés privées — masqués dans le rapport) |
| Authentification / session | Inspection des **JWT** (algorithme `none`, absence d'expiration, stockage côté client), détection du formulaire de connexion avec conseils de durcissement (MFA, limitation des tentatives) |
| Contrôle d'accès (IDOR) | Identifiants numériques/séquentiels exposés dans les URL, signalés pour revue manuelle ; sonde d'objet voisin en mode agressif |
| Injections avancées *(agressif)* | SQLi aveugle **booléenne** et **temporelle**, **injection de commande** — non destructif mais intrusif, **désactivé par défaut** (voir `--aggressive`) |
| Découverte de contenu | Scan par dictionnaire intégré (équivalent de gobuster) : pages d'administration, sauvegardes, fichiers de configuration et chemins cachés, avec filtrage des soft-404 — GET uniquement, aucune force brute d'identifiants |
| Services réseau | **SSH** (bannière, protocole SSH-1 obsolète, OpenSSH ancien, algorithmes KEX/chiffrement/MAC faibles lus dans le KEXINIT du serveur), **Telnet** (service en clair exposé), **FTP** (bannière, **connexion anonyme** autorisée) |
| Audit d'empreintes | Contrôle **hors ligne** intégré des empreintes faibles (équivalent de hashcat) : collecte les empreintes exposées (`.htpasswd`, HTML/JS, sauvegardes), identifie leur type et les teste contre une courte liste de mots de passe courants — hors ligne et borné, **usage autorisé uniquement** |
| Sous-domaines | Énumère les sous-domaines du domaine autorisé (transparence des certificats + liste DNS intégrée + exploration), liste les hôtes actifs, signale les environnements internes/dev/préprod exposés, et détecte la **prise de contrôle de sous-domaine** sur un CNAME abandonné — limité au seul domaine de la cible (profil `deep`) |
| Pages sensibles | Pour chaque page reconnue (admin, connexion, contact, tableau de bord, `/.git/`, `/backup/`…) : est-elle **exposée**, servie en **HTTPS**, **protégée** par authentification, et **divulgue**-t-elle un listing, une erreur ou un secret ? Un verdict clair par page (profils `full`/`pentest`/`deep`) |

### Profils
`--profile` : `passive` (page d'accueil, aucun test actif, pour un tiers), `quick`, `standard`, `full`, **`pentest`** (tout `full` + découverte de contenu, pages sensibles, CSRF, LFI, API/GraphQL, désérialisation, JWT, IDOR, audit d'empreintes), et **`deep`** (profil approfondi : tout `pentest` + énumération des sous-domaines et prise de contrôle, dictionnaires étendus — plus lent et plus intrusif, cibles autorisées uniquement). Les tests intrusifs (SQLi aveugle, injection de commande, sonde IDOR) ne s'activent qu'avec `--aggressive` (ou la case correspondante dans l'interface) et uniquement sur les profils `pentest`/`deep`.

### Outils externes
WebScan pilote ces outils et fusionne leurs résultats dans le même rapport. Pour les installer :
```bash
webscan install-tools            # tous
webscan install-tools nuclei     # un seul
webscan tools                    # état de chaque outil
```
Ou bouton « Installer les outils manquants » dans l'interface graphique.

| Outil | Installation automatique | Windows |
|---|---|---|
| nuclei | binaire officiel depuis GitHub dans `~/.webscan/bin` + modèles | ✅ |
| nmap | winget / brew / apt / dnf / pacman | ✅ via winget (accepter la fenêtre Windows et Npcap) |
| testssl.sh | code officiel dans `~/.webscan/testssl` | nécessite [Git for Windows](https://git-scm.com/download/win) (Git Bash) ou Docker Desktop |
| OWASP ZAP | image Docker officielle | nécessite [Docker Desktop](https://www.docker.com/products/docker-desktop/) démarré |

- [nuclei](https://github.com/projectdiscovery/nuclei) : milliers de modèles de vulnérabilités (tags `dos`, `intrusive`, `fuzz`, `bruteforce` exclus)
- [nmap](https://nmap.org) : services et versions (`-sV`, top 200 ports)
- [testssl.sh](https://testssl.sh) : audit TLS approfondi
- [OWASP ZAP](https://www.zaproxy.org) baseline via Docker : scan passif

## Installation

Python 3.10 ou plus récent.

```bash
git clone <url-du-depot> webscan && cd webscan
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install .                    # ou : pip install ".[pdf]" pour l'export PDF
```

## Interface graphique

```bash
webscan gui
```
Le navigateur s'ouvre sur `http://127.0.0.1:8765`. Saisissez le site, choisissez la profondeur, cochez l'attestation, retapez le nom d'hôte et lancez. Le journal défile en direct et le rapport s'affiche à la fin, avec téléchargement HTML / JSON / PDF et historique des rapports.

L'interface n'écoute que sur `127.0.0.1` et est protégée contre les requêtes forgées par d'autres sites (jeton aléatoire + vérification de l'en-tête Host).

## Ligne de commande

```bash
webscan scan https://monsite.fr                       # demande de confirmation interactive
webscan scan https://monsite.fr --i-am-authorized --authorized-by "Nom Prénom" --open
webscan scan monsite.fr --profile quick --format html,json,pdf -o rapports/
webscan scan https://monsite.fr --tools nuclei,zap --rate 3
webscan scan https://monsite.fr --header "Cookie: session=..."   # zone authentifiée
webscan tools                                         # outils externes détectés
```

| Option | Défaut | Rôle |
|---|---|---|
| `--profile` | `full` | `passive`, `quick`, `standard`, `full` (+ injections, pages sensibles), `pentest` (+ CSRF, LFI, API, désérialisation, JWT, IDOR), `deep` (+ sous-domaines et prise de contrôle) |
| `--rate` | `5` | Requêtes par seconde maximum |
| `--max-pages` | `30` | Pages explorées au maximum |
| `--max-requests` | `1500` | Budget total de requêtes |
| `--tools` | `auto` | `auto`, `none`, ou liste (`nuclei,nmap,testssl,zap`) |
| `--offline` | non | Ne pas interroger OSV.dev ni la NVD |
| `--ssrf-callback` | | URL de rappel (interactsh, webhook.site…) pour détecter les SSRF aveugles |
| `--nuclei-info` | non | Inclure les modèles nuclei « info » (beaucoup plus long) |
| `--nuclei-tags` | | Limiter nuclei à certaines familles (`cve,exposures,misconfig`…) |
| `--nuclei-severity` | | Sévérités nuclei à inclure (`high,critical`…) |
| `--nuclei-templates` | | Dossier de modèles nuclei personnalisés à ajouter |
| `--nuclei-update` | non | Mettre à jour les modèles nuclei avant le scan (CVE récentes) |
| `--aggressive` | non | Tests intrusifs non destructifs (SQLi aveugle booléenne/temporelle, injection de commande, sonde IDOR) — cibles autorisées uniquement |
| `--sql-delay` | `4` | Délai (s) des tests SQLi temporels en mode agressif |
| `--tool-timeout` | `3600` | Durée maximale par outil externe (s) |
| `--format` | `html,json` | Ajouter `pdf` si WeasyPrint est installé (sinon : ouvrir le HTML → Imprimer → PDF) |

Code de sortie : `2` si des problèmes critiques ou élevés sont trouvés, `0` sinon (utile en CI).

## Docker (avec nmap, testssl.sh et nuclei inclus)

```bash
docker build -t webscan .
docker run --rm -v "$PWD/reports:/reports" webscan scan https://monsite.fr --i-am-authorized
```

Variable d'environnement facultative `NVD_API_KEY` : clé gratuite de la NVD (https://nvd.nist.gov/developers/request-an-api-key) pour des recherches de CVE plus rapides.

Durée indicative : modules intégrés en moins d'une minute ; nuclei de 10 à 60 minutes selon le débit choisi.

## Garde-fous
- Attestation d'autorisation obligatoire (case + nom d'hôte retapé, ou `--i-am-authorized`), consignée dans le rapport.
- Requêtes limitées à l'hôte cible, débit plafonné, budget maximal, ralentissement automatique sur HTTP 429/503.
- GET uniquement pour les tests d'injection ; aucun formulaire POST soumis, aucun test temporel, aucune exploitation.
- L'exploration ne suit pas les liens du type `logout`, `delete`, `remove`, `unsubscribe`.
- Les secrets découverts (fichiers `.env`, clés) sont masqués dans le rapport.

## Limites
WebScan aide le pentest mais ne le remplace pas : il ne teste pas la logique métier et ne se connecte pas tout seul (fournissez un cookie de session via `--header` pour un scan authentifié). Le profil `pentest` et `--aggressive` ajoutent CSRF, LFI, API/GraphQL, désérialisation, JWT, IDOR et SQLi aveugle (booléenne/temporelle) + injection de commande, mais les résultats restent des indicateurs à confirmer manuellement. Pour aller plus loin, activez nuclei (avec `--nuclei-update` pour les CVE récentes) et ZAP.

## Développement

```bash
pip install -e ".[dev]"
pytest                      # scan de bout en bout contre une application vulnérable locale (tests/lab_app.py)
python tests/lab_app.py     # lancer le lab à la main sur http://127.0.0.1:8081
```

Contributions bienvenues : nouveaux chemins sensibles (`webscan/checks/exposure.py`), règles de versions (`webscan/checks/fingerprint.py`), modules de vérification (`webscan/checks/`).

## Licence
MIT, voir [LICENSE](LICENSE).

## Nouveautés 0.6

- **Énumération des sous-domaines** (profil `deep`) : découvre les sous-domaines du domaine autorisé via les journaux de transparence des certificats (crt.sh), une liste DNS intégrée et les noms vus pendant l'exploration ; liste les sous-domaines actifs avec leur IP/CNAME et bannière HTTP. Strictement limité au domaine de la cible — jamais de balayage d'Internet.
- **Détection de prise de contrôle de sous-domaine** : signale un CNAME abandonné pointant vers un service tiers non revendiqué (GitHub Pages, S3, Heroku, Azure, Netlify, Shopify…) qu'un attaquant pourrait réenregistrer sous votre nom.
- **Revue des pages sensibles** (profils `full`, `pentest`, `deep`) : vérifie les pages reconnaissables (`/admin`, `/login`, `/contact`, `/dashboard`, `/.git/`, `/backup/`, `/phpmyadmin/`…) et rend un verdict clair par page — exposée ? servie en HTTPS ? authentification exigée ? information divulguée ? — pour voir d'un coup d'œil ce qui est **sécurisé ou non**.
- **Profil de scan `deep`** : un mode plus lent et plus complet qui exécute tous les modules (dont l'énumération de sous-domaines) avec des dictionnaires étendus. Plus intrusif — cibles autorisées uniquement, même attestation de consentement.
- Formulations du rapport et libellés de l'interface plus professionnels ; version portée à 0.6.0. Aucune nouvelle dépendance (crt.sh via `requests`, DNS via `dnspython`, déjà requis).

## Nouveautés 0.5

- **Découverte de contenu** (équivalent de gobuster, intégré) : scan par dictionnaire des chemins courants avec filtrage des soft-404 (profil `pentest`).
- **Contrôles SSH / Telnet / FTP** : bannières des services, protocole SSH-1 obsolète, OpenSSH ancien, algorithmes SSH faibles (lus dans le KEXINIT du serveur, sans dépendance), Telnet exposé et connexion FTP anonyme.
- **Audit d'empreintes hors ligne** (équivalent de hashcat, intégré) : repère les empreintes exposées, identifie leur type et signale celles qui tombent face à une courte liste de mots de passe courants — 100 % hors ligne, usage autorisé uniquement.
- Formulations du rapport et libellés de l'interface plus professionnels ; version portée à 0.5.0.
- Extra facultatif : `pip install ".[hash]"` active le test des empreintes salées (bcrypt, sha*crypt, apr1) ; l'audit des algorithmes SSH ne nécessite rien.

## Nouveautés 0.4

- Chaque problème : catégorie OWASP Top 10:2025, étapes de l'attaquant, exemple, impact, correctif et vérification.
- Test d'inclusion de fichier (profil `pentest`) : wrappers PHP, erreurs `include()`, preuve `data://` avec `--aggressive`, inclusion distante avec `--rfi-url` (fichier texte témoin que vous hébergez, contenant `<?php echo 'wsc-'.(6*7*1009);?>`).
- Contrôles SPF, DMARC et CAA.
- Nouveau rapport : couverture, résumé, plan d'action, export CSV, `--client`, `--prepared-by`.
- Contre-vérification : `webscan compare avant.json apres.json`.
- [Idées d'offres de service](docs/SERVICES.md).
