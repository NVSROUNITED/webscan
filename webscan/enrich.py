"""Complète chaque résultat avec : où se trouve le problème, comment un attaquant peut en profiter,
et des astuces concrètes de correction (exemples de configuration nginx / Apache / code)."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlparse

from . import playbook
from .models import Finding

# préfixe d'identifiant -> (scénario d'attaque, astuces)
KB: list[tuple[str, str, list[str]]] = [
    ("HDR-HSTS", "Sur un Wi-Fi public ou un réseau compromis, l'attaquant intercepte la première visite en HTTP et empêche la bascule en HTTPS (SSL stripping) : il lit alors identifiants et cookies en clair et peut modifier les pages.",
     ["nginx : add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
      "Apache : Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
      "Une fois stable, ajoutez « preload » et inscrivez le domaine sur hstspreload.org."]),
    ("HDR-CSP", "Sans CSP, la moindre faille XSS permet à l'attaquant d'exécuter n'importe quel script dans la page : vol de session, faux formulaire de connexion, redirection vers un site piégé, minage de cryptomonnaie.",
     ["Commencez en mode test : Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp-report",
      "Puis passez en mode bloquant : default-src 'self'; script-src 'self' 'nonce-<aléatoire>'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
      "Évitez 'unsafe-inline' : déplacez les scripts inline dans des fichiers .js ou utilisez des nonces.",
      "Outil d'aide : https://csp-evaluator.withgoogle.com/"]),
    ("HDR-CLICKJACK", "L'attaquant intègre votre site dans une iframe invisible sur sa propre page et incite la victime à cliquer : elle valide sans le savoir une action (changer son e-mail, supprimer un compte, payer).",
     ["nginx : add_header X-Frame-Options \"DENY\" always;", "Apache : Header always set X-Frame-Options \"DENY\"",
      "Équivalent moderne : Content-Security-Policy: frame-ancestors 'none' (ou 'self' si vous intégrez vos propres pages)."]),
    ("HDR-NOSNIFF", "Un fichier envoyé par un utilisateur (image, texte) peut être interprété par le navigateur comme du JavaScript ou du HTML, ouvrant la voie à une XSS.",
     ["nginx : add_header X-Content-Type-Options \"nosniff\" always;", "Apache : Header always set X-Content-Type-Options \"nosniff\""]),
    ("HDR-REFERRER", "Les URL complètes (avec jetons de réinitialisation, identifiants de session ou données personnelles dans les paramètres) sont transmises aux sites tiers via l'en-tête Referer.",
     ["nginx : add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;", "Ne mettez jamais de jeton secret dans une URL."]),
    ("HDR-PERMISSIONS", "Un script tiers ou injecté peut demander l'accès à la caméra, au micro ou à la position de vos visiteurs au nom de votre site.",
     ["add_header Permissions-Policy \"camera=(), microphone=(), geolocation=(), payment=()\" always;"]),
    ("HDR-DISCLOSURE", "L'attaquant connaît immédiatement le logiciel et sa version exacte : il cherche les CVE correspondantes et lance un exploit ciblé sans tâtonner (les robots font cela automatiquement sur tout Internet).",
     ["nginx : server_tokens off;", "Apache : ServerTokens Prod et ServerSignature Off", "PHP : expose_php = Off dans php.ini",
      "Express : app.disable('x-powered-by')", "Masquer la version ne remplace pas la mise à jour."]),
    ("TLS-NO-REDIRECT", "Les visiteurs qui tapent l'adresse sans https:// restent en HTTP : l'attaquant sur le même réseau lit et modifie tout le trafic.",
     ["nginx : server { listen 80; return 301 https://$host$request_uri; }", "Apache : Redirect permanent / https://votre-domaine/"]),
    ("TLS-NOT-HTTPS", "Tout transite en clair : mots de passe, cookies de session et données personnelles sont lisibles par quiconque est sur le chemin (Wi-Fi, FAI, proxy).",
     ["Certificat gratuit : sudo certbot --nginx (ou --apache) avec Let's Encrypt.", "Puis redirigez HTTP vers HTTPS et activez HSTS."]),
    ("TLS-CERT", "Les visiteurs voient une alerte et prennent l'habitude de l'ignorer : un attaquant peut alors présenter son propre faux certificat sans éveiller les soupçons et intercepter le trafic.",
     ["Utilisez un certificat d'une autorité reconnue (Let's Encrypt) couvrant tous les noms (SAN).",
      "Servez la chaîne complète : fullchain.pem (nginx ssl_certificate) et non cert.pem seul.",
      "Automatisez le renouvellement : systemctl list-timers | grep certbot, ou une tâche cron « certbot renew »."]),
    ("TLS-OLD", "Les anciens protocoles permettent des attaques de déchiffrement (BEAST, POODLE) ou de rétrogradation par un attaquant en position d'interception.",
     ["nginx : ssl_protocols TLSv1.2 TLSv1.3;", "Apache : SSLProtocol -all +TLSv1.2 +TLSv1.3",
      "Générateur de configuration fiable : https://ssl-config.mozilla.org/"]),
    ("TLS-WEAK", "Un chiffrement faible peut être cassé ou forgé, permettant de lire ou falsifier les échanges.",
     ["Utilisez le profil « Intermediate » de https://ssl-config.mozilla.org/ et une clé RSA 2048+ ou ECDSA P-256."]),
    ("TLS-NO-13", "Pas d'attaque directe, mais TLS 1.3 supprime des mécanismes anciens exploitables et accélère les connexions.",
     ["nginx : ssl_protocols TLSv1.2 TLSv1.3; (nécessite OpenSSL 1.1.1+)"]),
    ("COOKIE", "Sans HttpOnly, une XSS vole le cookie de session avec document.cookie ; sans Secure, il part en clair sur HTTP et peut être intercepté ; sans SameSite, un site tiers peut déclencher des actions authentifiées (CSRF). L'attaquant prend alors le contrôle du compte de la victime.",
     ["PHP : session.cookie_secure=1, session.cookie_httponly=1, session.cookie_samesite=Lax dans php.ini",
      "Express : cookie: { secure: true, httpOnly: true, sameSite: 'lax' }",
      "Django : SESSION_COOKIE_SECURE = True, CSRF_COOKIE_SECURE = True",
      "nginx (en dernier recours) : proxy_cookie_flags ~ secure httponly samesite=lax;"]),
    ("CORS-REFLECT", "L'attaquant crée une page qui, visitée par un utilisateur connecté à votre site, lit en JavaScript les réponses de votre API (données personnelles, jetons) et les envoie chez lui.",
     ["Remplacez le reflet de l'en-tête Origin par une liste blanche explicite (ex. https://app.votre-domaine.fr).",
      "N'envoyez Access-Control-Allow-Credentials: true que pour des origines de cette liste.", "Ajoutez Vary: Origin."]),
    ("CORS-NULL", "L'origine « null » peut être obtenue depuis une iframe sandbox ou un fichier local : un attaquant l'utilise pour lire les réponses authentifiées de votre site.",
     ["Ne jamais autoriser l'origine « null ».", "Utilisez une liste blanche d'origines HTTPS précises."]),
    ("CORS-WILDCARD", "N'importe quel site peut lire ces réponses ; sans gravité si le contenu est public, grave si l'accès est restreint par IP ou réseau interne.",
     ["Limitez Access-Control-Allow-Origin aux domaines qui en ont besoin."]),
    ("EXPO-ENV", "Le fichier contient en général les mots de passe de base de données, clés d'API, clés de chiffrement : l'attaquant se connecte directement à vos services, vole les données ou forge des sessions administrateur.",
     ["Supprimez le fichier de la racine web et considérez TOUS les secrets qu'il contenait comme compromis : changez-les.",
      "nginx : location ~ /\\.(?!well-known) { deny all; }", "Apache : <FilesMatch \"^\\.\"> Require all denied </FilesMatch>",
      "Placez .env au-dessus du dossier public (ex. /var/www/app/.env avec racine /var/www/app/public)."]),
    ("EXPO-GIT", "Avec des outils comme git-dumper, l'attaquant télécharge tout le code source et son historique : il y trouve des mots de passe oubliés et des failles à exploiter.",
     ["nginx : location ~ /\\.git { deny all; }", "Ne déployez pas le dossier .git (utilisez git archive ou une CI).",
      "Recherchez les secrets dans l'historique (gitleaks) et changez-les."]),
    ("EXPO-SQL", "Le dump contient la base entière : comptes, mots de passe hachés, données clients. Fuite de données directe (obligation de notification RGPD).",
     ["Supprimez le fichier, stockez les sauvegardes hors de la racine web et chiffrées.", "Analysez les journaux d'accès pour savoir s'il a été téléchargé."]),
    ("EXPO-ADMIN", "L'attaquant tente des mots de passe en masse (bourrage d'identifiants) ou exploite une faille de l'interface d'administration.",
     ["Restreignez par IP : nginx allow 1.2.3.4; deny all; dans la location d'admin.", "Activez la double authentification et limitez les tentatives (fail2ban)."]),
    ("EXPO-DIRLIST", "L'attaquant parcourt les fichiers comme dans un explorateur et trouve sauvegardes, fichiers envoyés par les utilisateurs ou documents internes.",
     ["nginx : autoindex off;", "Apache : Options -Indexes"]),
    ("EXPO-ROBOTS", "robots.txt sert de carte au trésor : l'attaquant visite en priorité les chemins que vous vouliez cacher.",
     ["Protégez ces chemins par authentification au lieu de les lister."]),
    ("EXPO-SECURITYTXT", "Pas d'attaque : sans contact, un chercheur qui trouve une faille ne sait pas à qui la signaler.",
     ["Créez /.well-known/security.txt avec Contact: mailto:securite@votre-domaine et Expires: (générateur : securitytxt.org)."]),
    ("EXPO", "L'attaquant récupère des informations internes (configuration, versions, chemins, parfois des secrets) qui facilitent une attaque plus grave.",
     ["Retirez le fichier de la racine web ou bloquez son accès dans la configuration du serveur.",
      "nginx : location = /chemin { deny all; }   Apache : <Location /chemin> Require all denied </Location>"]),
    ("SRV-", "Des robots scannent Internet en permanence à la recherche de ces versions : dès qu'un exploit public existe, l'attaque est automatisée (prise de contrôle du serveur, vol de données, déni de service selon la CVE). Le composant touché doit être actif pour que la faille soit exploitable.",
     ["Mettez à jour vers la version indiquée, puis vérifiez avec « nginx -v », « apachectl -v » ou « php -v ».",
      "En attendant : désactivez le module touché s'il n'est pas utilisé (ex. a2dismod nom_module sous Apache).",
      "Abonnez-vous aux avis de sécurité de l'éditeur et activez les mises à jour automatiques de sécurité (unattended-upgrades)."]),
    ("CVE-", "Des exploits publics existent pour ces bibliothèques : selon la CVE, l'attaquant peut injecter du script (XSS) ou détourner le comportement de la page.",
     ["Mettez à jour la bibliothèque (npm update / remplacez le fichier par la dernière version).", "Utilisez npm audit ou Dependabot pour être prévenu."]),
    ("PORT-", "Un service exposé est une porte d'entrée supplémentaire : attaque par mots de passe, exploitation de failles du service, ou accès direct aux données (Redis, MongoDB, Elasticsearch sans mot de passe sont régulièrement pillés et rançonnés).",
     ["Fermez le port au pare-feu : sudo ufw deny <port> (ou règle du groupe de sécurité cloud).",
      "Faites écouter les bases de données sur 127.0.0.1 uniquement (bind-address / bind 127.0.0.1).", "Accès d'administration via VPN ou tunnel SSH."]),
    ("CFG-METHODS", "PUT/DELETE mal configurés peuvent permettre de déposer ou supprimer des fichiers ; TRACE aide à voler des en-têtes sensibles.",
     ["nginx : if ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }", "Apache : TraceEnable off et <LimitExcept GET POST> Require all denied </LimitExcept>"]),
    ("CFG-TRACE", "Combinée à une XSS, la méthode TRACE peut renvoyer des en-têtes normalement inaccessibles au JavaScript (Cross-Site Tracing).",
     ["Apache : TraceEnable off"]),
    ("CFG-ERRORS", "Les traces d'erreur révèlent chemins, requêtes SQL, versions et parfois des secrets ; un debugger actif (Werkzeug, Laravel) peut même permettre d'exécuter du code à distance.",
     ["Django : DEBUG = False ; Laravel : APP_DEBUG=false ; PHP : display_errors = Off", "Affichez une page d'erreur générique et journalisez les détails côté serveur."]),
    ("CFG-MIXED", "Sur un réseau compromis, l'attaquant remplace le script chargé en HTTP par le sien : il contrôle alors toute la page HTTPS.",
     ["Chargez toutes les ressources en https://.", "Filet de sécurité : Content-Security-Policy: upgrade-insecure-requests"]),
    ("CFG-INSECURE-FORM", "Le mot de passe circule en clair ou finit dans l'historique du navigateur et les journaux des serveurs/proxys : l'attaquant le récupère facilement.",
     ["Formulaire : method=\"post\" et action en https://.", "Servez toute la page de connexion en HTTPS."]),
    ("CFG-THIRDPARTY", "Si le fournisseur du script est compromis (attaque de la chaîne d'approvisionnement), le code malveillant s'exécute sur toutes vos pages (vol de cartes bancaires type Magecart).",
     ["Ajoutez l'attribut integrity=\"sha384-…\" crossorigin=\"anonymous\" aux balises <script> (générateur : srihash.org).", "Hébergez localement les bibliothèques quand c'est possible."]),
    ("INJ-XSS", "L'attaquant envoie à la victime un lien contenant un script ; en cliquant, la victime exécute ce script sur votre site : vol de session, actions en son nom, faux formulaire de connexion, défiguration.",
     ["Échappez toute donnée affichée : htmlspecialchars($v, ENT_QUOTES, 'UTF-8') en PHP, {{ v }} (auto-échappé) en Jinja/Twig, textContent au lieu de innerHTML en JS.",
      "Ajoutez une CSP stricte en défense en profondeur.", "Validez le format attendu des paramètres (nombre, liste de valeurs…)."]),
    ("INJ-SQLI", "L'attaquant modifie la requête SQL : il extrait toute la base (comptes, données clients), contourne l'authentification, modifie les données, parfois prend le contrôle du serveur (outils automatiques comme sqlmap).",
     ["PHP PDO : $st = $pdo->prepare('SELECT * FROM t WHERE id = ?'); $st->execute([$id]);",
      "Python : cursor.execute('SELECT * FROM t WHERE id = %s', (id,)) ; jamais de f-string ou de concaténation.",
      "Utilisez un compte de base de données aux droits minimaux et masquez les erreurs SQL en production."]),
    ("INJ-REDIRECT", "L'attaquant envoie un lien qui commence par votre domaine de confiance mais redirige vers son faux site (hameçonnage), ou vole des jetons OAuth transmis lors de la redirection.",
     ["N'acceptez que des chemins relatifs commençant par « / » (et pas « // »).", "Ou utilisez une liste blanche de destinations / un identifiant au lieu d'une URL."]),
    ("SSRF", "L'attaquant fait faire des requêtes à votre serveur vers votre réseau interne : il lit le service de métadonnées cloud (et vole les clés AWS/Azure/GCP), accède à des interfaces d'administration internes, lit des fichiers locaux ou scanne le réseau interne.",
     ["Liste blanche des domaines autorisés ; refusez les IP privées après résolution DNS (attention au DNS rebinding : vérifiez l'IP réellement contactée).",
      "N'autorisez que http/https (pas file://, gopher://, dict://) et ne suivez pas les redirections.",
      "AWS : imposez IMDSv2 (HttpTokens=required) ; isolez le service qui récupère les URL dans un réseau sans accès interne."]),
    ("INJ-DOMXSS", "L'attaquant place une charge dans la partie de l'URL que lit le JavaScript (après #, dans la query, le referer ou un cookie) ; le script l'injecte dans la page et exécute le code dans le navigateur de la victime, sans que le serveur ne voie jamais la charge.",
     ["Remplacez innerHTML par textContent, et document.write par des créations d'éléments DOM.",
      "Assainissez toute donnée non fiable avec DOMPurify avant de l'insérer en HTML.",
      "Bannissez eval() et new Function() sur des données issues de l'URL ou de l'utilisateur."]),
    ("CSRF", "L'attaquant publie sur son site un formulaire ou une requête cachée vers le vôtre ; quand une victime connectée visite la page, son navigateur envoie la requête avec ses cookies et exécute une action en son nom (changer l'e-mail, le mot de passe, virer de l'argent).",
     ["Ajoutez un jeton anti-CSRF unique par session, caché dans chaque formulaire, et vérifiez-le côté serveur à chaque POST.",
      "Mettez SameSite=Lax (ou Strict) sur les cookies de session.",
      "Pour les API, exigez un en-tête personnalisé (X-Requested-With) ou le motif double-submit cookie.",
      "Frameworks : CSRF_COOKIE / {% csrf_token %} (Django), @csrf (Laravel), csurf (Express)."]),
    ("TRAV", "L'attaquant remplace le nom de fichier attendu par un chemin comme ../../../../etc/passwd : le serveur lit et renvoie un fichier arbitraire (code source, configuration, secrets). Combiné aux journaux ou aux wrappers, cela mène souvent à l'exécution de code.",
     ["N'acceptez jamais un chemin complet de l'utilisateur : utilisez une liste blanche d'identifiants mappés vers des fichiers.",
      "Interdisez « .. », « / » et les octets nuls dans les entrées de nom de fichier.",
      "Canonisez le chemin (realpath) et vérifiez qu'il reste bien dans le dossier autorisé avant d'ouvrir le fichier."]),
    ("INC-", "Le paramètre choisit le fichier que le serveur inclut : l'attaquant lit le code source avec les wrappers PHP, et si les inclusions distantes sont autorisées, fait exécuter son propre code.",
     ["Utilisez une liste blanche : identifiant de page -> fichier fixe.", "php.ini : allow_url_include = Off et allow_url_fopen = Off.",
      "Limitez les dossiers lisibles avec open_basedir."]),
    ("MAIL-", "L'attaquant envoie des e-mails qui semblent venir de votre domaine pour piéger vos clients ou vos employés.",
     ["Publiez SPF, activez la signature DKIM chez votre fournisseur d'e-mail, puis DMARC.", "Testez avec https://www.mail-tester.com/ après chaque changement."]),
    ("API-GRAPHQL", "Avec le schéma complet obtenu par introspection, l'attaquant découvre toutes les requêtes et mutations (y compris celles non prévues pour le public) et construit des requêtes ciblées pour extraire des données ou déclencher des actions.",
     ["Désactivez l'introspection en production (introspection: false avec Apollo).",
      "Limitez la profondeur et la complexité des requêtes pour éviter les abus.",
      "Appliquez un contrôle d'accès par champ, pas seulement sur l'endpoint."]),
    ("API-SWAGGER", "La documentation publique décrit chaque endpoint, paramètre et modèle de données : l'attaquant dispose d'une carte complète de l'API et cible directement les opérations sensibles.",
     ["Protégez la documentation par authentification ou filtrage par IP.",
      "Ne déployez pas Swagger-UI / les specs OpenAPI en production, ou servez-les sur un réseau interne."]),
    ("API-ACTUATOR", "Les endpoints de gestion exposent la configuration, les variables d'environnement, les mappings et parfois un dump mémoire : l'attaquant y récupère mots de passe, clés et jetons, puis pivote vers une compromission complète.",
     ["Exposez uniquement /actuator/health et /actuator/info ; protégez le reste par authentification.",
      "Spring : management.endpoints.web.exposure.include=health,info et Spring Security sur /actuator/**.",
      "Ne jamais exposer env, heapdump, mappings, configprops publiquement."]),
    ("DESER", "Si l'application reconstruit un objet à partir de données venues du client (cookie, champ caché, paramètre), l'attaquant forge un objet malveillant (chaîne de gadgets) qui, à la désérialisation, exécute du code sur le serveur.",
     ["Ne désérialisez jamais de données non fiables : préférez un format de données pur (JSON) sans reconstruction d'objets.",
      "Si c'est inévitable, signez/chiffrez l'état côté serveur et imposez une liste blanche de classes (ObjectInputFilter en Java, allowed_classes=false en PHP).",
      ".NET : activez enableViewStateMac et chiffrez le ViewState, gardez la machineKey secrète."]),
    ("SECRET", "Un secret laissé dans le HTML ou le JavaScript est lisible par tout le monde : l'attaquant copie la clé et appelle directement le service tiers, la base de données ou l'API à vos frais, ou usurpe votre application côté serveur.",
     ["Révoquez et régénérez immédiatement tout secret trouvé : considérez-le comme compromis.",
      "Gardez les clés secrètes côté serveur (variables d'environnement, coffre à secrets) ; ne les intégrez jamais au bundle front.",
      "Pour le front, n'utilisez que des clés publiques restreintes par domaine/referer.",
      "Ajoutez un scan de secrets (gitleaks, truffleHog) à votre CI."]),
    ("AUTH-JWT-NONE", "L'attaquant modifie la charge du JWT (par ex. role=admin), met alg=none et retire la signature : si le serveur l'accepte, il se fait passer pour n'importe qui, administrateur compris.",
     ["Imposez l'algorithme attendu à la vérification ; ne lisez jamais alg depuis le jeton reçu.",
      "Refusez explicitement alg=none et utilisez une clé/secret fort.",
      "Préférez une bibliothèque JWT maintenue et testée."]),
    ("AUTH-JWT", "Un jeton sans expiration ou stocké de façon lisible peut être volé (XSS, journaux) et réutilisé durablement par l'attaquant pour garder l'accès au compte.",
     ["Ajoutez une expiration courte (exp) et une rotation/révocation des jetons.",
      "Stockez le jeton dans un cookie HttpOnly+Secure+SameSite plutôt que dans localStorage."]),
    ("AUTH-LOGIN", "Sans limitation ni MFA, l'attaquant teste des milliers de mots de passe (force brute, bourrage d'identifiants issus de fuites) jusqu'à entrer dans un compte.",
     ["Limitez les tentatives (temporisation, CAPTCHA après N échecs) et activez la double authentification (MFA).",
      "Utilisez un message d'erreur identique pour « identifiant inconnu » et « mot de passe incorrect ».",
      "Surveillez et alertez sur les pics d'échecs de connexion (fail2ban, WAF)."]),
    ("ACCESS-IDOR", "L'attaquant remplace un numéro d'identifiant par celui d'un autre utilisateur ; si le serveur ne vérifie pas la propriété de l'objet, il lit ou modifie les données d'autrui (factures, messages, comptes).",
     ["Vérifiez côté serveur, à chaque requête, que l'objet demandé appartient bien à l'utilisateur connecté.",
      "Utilisez des identifiants non devinables (UUID) au lieu de numéros séquentiels.",
      "Centralisez le contrôle d'accès plutôt que de le répéter à chaque endpoint."]),
    ("AGG-SQLI", "En injectant des conditions ou des pauses SQL, l'attaquant extrait toute la base caractère par caractère (sqlmap automatise cela), contourne l'authentification et peut parfois exécuter des commandes sur le serveur.",
     ["Requêtes préparées / paramétrées (ou ORM) partout ; jamais de concaténation de chaîne dans une requête.",
      "Validez le type et le format des entrées, et appliquez le moindre privilège au compte de base de données.",
      "Masquez les erreurs SQL en production."]),
    ("AGG-CMDI", "Le paramètre est passé à un shell : l'attaquant enchaîne ses propres commandes (;id, |nc…) et obtient l'exécution de code, donc le contrôle du serveur, le vol de données et le pivot vers le réseau interne.",
     ["N'appelez jamais un shell avec des données utilisateur : utilisez les API natives et subprocess avec une liste d'arguments (shell=False).",
      "Si une commande externe est indispensable, liste blanche stricte des valeurs et échappement adapté.",
      "Exécutez le service avec des droits minimaux et isolez-le (conteneur, seccomp)."]),
    ("DISC-", "Chaque ressource accessible agrandit la surface d'attaque : l'attaquant cartographie le site avec un outil de découverte (gobuster, dirb) et trouve des pages d'administration, des sauvegardes ou des fichiers de configuration oubliés qu'il attaque ensuite directement.",
     ["Retirez de la racine web tout ce qui n'a pas à être public (sauvegardes, dumps, anciens scripts).",
      "Protégez les interfaces d'administration par authentification et liste d'IP.",
      "Renvoyez 404 pour les chemins inexistants et désactivez le listing de répertoires."]),
    ("SSH-", "Un service SSH exposé est une cible de choix : l'attaquant tente des mots de passe par force brute ou bourrage d'identifiants, et exploite un protocole SSH-1 ou des algorithmes faibles pour intercepter ou déchiffrer la session.",
     ["Restreignez SSH à un VPN ou à une liste d'IP de confiance (pare-feu).",
      "Désactivez l'authentification par mot de passe (PasswordAuthentication no) au profit des clés.",
      "N'autorisez que SSH-2 et des algorithmes modernes ; auditez avec https://ssh-audit.com/.",
      "Maintenez OpenSSH à jour et activez fail2ban."]),
    ("TELNET-", "Telnet transmet identifiants et commandes en clair : un attaquant sur le chemin réseau (Wi-Fi, FAI, réseau local) lit le mot de passe administrateur et prend le contrôle de l'équipement.",
     ["Désactivez Telnet et remplacez-le par SSH.", "Fermez le port 23 au pare-feu.",
      "Vérifiez qu'aucun équipement réseau (routeur, caméra, IoT) ne l'expose encore."]),
    ("FTP-", "Le FTP transmet tout en clair et, s'il autorise la connexion anonyme, n'importe qui peut lister et télécharger les fichiers, parfois en déposer : l'attaquant récupère des données ou dépose un fichier malveillant.",
     ["Remplacez le FTP par SFTP (via SSH) ou FTPS explicite.",
      "Désactivez l'accès anonyme (anonymous_enable=NO sous vsftpd).",
      "Restreignez l'accès par IP et cloisonnez les utilisateurs (chroot, lecture seule)."]),
    ("HASH-", "Une empreinte de mot de passe exposée se casse hors ligne, sans aucune limite de tentatives : l'attaquant essaie des millions de mots de passe jusqu'à retrouver l'original, puis se connecte normalement avec les identifiants de la victime.",
     ["Retirez immédiatement toute empreinte du contenu public et considérez les comptes comme compromis.",
      "Imposez des mots de passe robustes et la double authentification.",
      "Côté serveur, hachez avec un algorithme lent et salé (bcrypt, argon2), jamais en MD5/SHA brut."]),
    ("SUBDO-TAKEOVER", "Le sous-domaine pointe (CNAME) vers un service tiers qui ne revendique plus la ressource. L'attaquant recrée la ressource (bucket, page, application) chez ce fournisseur et sert alors son propre contenu sous votre nom de domaine : hameçonnage très crédible, et vol des cookies posés sur le domaine parent s'ils sont partagés.",
     ["Supprimez immédiatement l'enregistrement DNS s'il n'est plus utilisé.",
      "Sinon, reprenez possession de la ressource chez le fournisseur (recréez le bucket / l'application / la page).",
      "Tenez un inventaire des CNAME pointant vers des services externes et vérifiez-le régulièrement (outils : subjack, nuclei takeover)."]),
    ("SUBDO-SENSITIVE", "Un environnement de développement, de pré-production ou d'administration exposé est souvent moins durci que la production (mots de passe par défaut, versions anciennes, données réelles copiées) : l'attaquant le cible en priorité pour entrer dans le système d'information.",
     ["Rendez ces environnements inaccessibles depuis Internet : VPN, filtrage par IP, ou authentification forte.",
      "N'utilisez jamais de données de production sur un environnement de test.",
      "Mettez ces environnements à jour comme la production et changez tous les comptes par défaut."]),
    ("SUBDO-", "Chaque sous-domaine public est une porte d'entrée supplémentaire : l'attaquant cartographie votre surface d'attaque (transparence des certificats, DNS) et attaque le maillon le plus faible, souvent un service oublié ou mal configuré.",
     ["Recensez tous les sous-domaines publics et retirez ceux qui ne servent plus (et leurs enregistrements DNS).",
      "Appliquez à chaque sous-domaine les mêmes contrôles qu'au site principal (TLS, en-têtes, mises à jour).",
      "Surveillez la transparence des certificats (crt.sh, outils de monitoring) pour détecter les nouveaux noms."]),
    ("PAGE-UNPROTECTED", "Une page d'administration ou un dossier de données accessible sans authentification est consultable par n'importe qui : l'attaquant lit ou modifie directement les données, ou prend la main sur l'administration du site.",
     ["Exigez une authentification sur toutes les pages sensibles et vérifiez le contrôle d'accès côté serveur.",
      "Restreignez l'administration par IP ou derrière un VPN, et activez la double authentification.",
      "Retirez de la racine web les dossiers de données (sauvegardes, journaux, téléversements) qui n'ont pas à être publics."]),
    ("PAGE-CLEARTEXT", "Une page de connexion ou d'administration servie en HTTP transmet les identifiants en clair : un attaquant sur le chemin réseau (Wi-Fi, FAI, proxy) les lit et prend le contrôle du compte.",
     ["Servez tout le site en HTTPS (certificat Let's Encrypt gratuit).",
      "Redirigez systématiquement HTTP vers HTTPS et activez HSTS.",
      "Ne proposez jamais de formulaire de connexion sur une page non chiffrée."]),
    ("PAGE-LEAK", "La page révèle un listing de répertoire, une trace d'erreur technique ou un secret : l'attaquant y apprend la structure interne, les versions et les chemins, ou récupère directement des identifiants pour une attaque ciblée.",
     ["Désactivez le listing de répertoires (autoindex off / Options -Indexes).",
      "Passez en pages d'erreur génériques et coupez le mode debug en production.",
      "Retirez tout secret du contenu servi et considérez comme compromis ceux déjà exposés."]),
    ("PAGE-", "Une page sensible mal protégée (administration, connexion, données) est le premier endroit qu'un attaquant teste : accès direct, essais de mots de passe, ou lecture d'informations internes selon le défaut.",
     ["Exigez une authentification et un contrôle d'accès côté serveur sur chaque page sensible.",
      "Servez les pages de connexion en HTTPS et limitez les tentatives.",
      "Ne laissez aucune donnée interne (sauvegardes, journaux, configuration) accessible publiquement."]),
    ("NUCLEI", "Problème détecté par un modèle nuclei : voir la description pour le scénario d'exploitation propre à cette vulnérabilité.", []),
    ("ZAP", "Alerte détectée par OWASP ZAP : voir la description pour l'impact.", []),
    ("TESTSSL", "Une faiblesse TLS peut permettre à un attaquant en position d'interception de déchiffrer ou d'altérer les échanges, ou fait afficher des alertes aux visiteurs.",
     ["Générez une configuration TLS moderne sur https://ssl-config.mozilla.org/ puis relancez le scan."]),
]


def _location(f: Finding, target: str) -> str:
    fid, title, url = f.id, f.title, f.url or target
    m = re.search(r"paramètre « ([^»]+) »", title)
    if m:
        p = urlparse(url)
        return f"Paramètre « {m.group(1).strip()} » de la page {p.path or '/'} ({p.scheme}://{p.netloc}{p.path})"
    m = re.search(r"Cookie « ([^»]+) »", title)
    if m:
        return f"Cookie « {m.group(1)} », défini par la réponse de {url} (en-tête Set-Cookie)"
    if fid.startswith("HDR-DISCLOSURE"):
        return f"En-tête de réponse HTTP « {fid.split('-', 2)[2].title()} » renvoyé par {url}"
    if fid.startswith("HDR-"):
        return f"En-têtes de réponse HTTP de {url} (configuration du serveur web ou de l'application)"
    if fid.startswith(("TLS-", "TESTSSL")):
        return f"Configuration TLS du serveur {urlparse(target).netloc} (certificat et directives ssl_* / SSL*)"
    if fid.startswith("CORS"):
        return f"En-têtes Access-Control-Allow-* renvoyés par {url}"
    if fid.startswith("PORT-") and fid != "PORT-SUMMARY":
        return f"Hôte {urlparse(target).hostname}, port TCP {fid.split('-')[1]}"
    if fid.startswith("SRV-"):
        return f.description.split("Où : ", 1)[1].split(".")[0] if "Où : " in f.description else f"Serveur {urlparse(target).netloc}"
    if fid.startswith("CVE-"):
        return f.evidence or url
    if f.url:
        return f.url
    first = (f.evidence or "").strip().splitlines()
    return first[0][:200] if first else target


def enrich(findings: list[Finding], target: str) -> list[Finding]:
    for f in findings:
        if not f.location:
            f.location = _location(f, target)
        if not f.attack or not f.tips:
            for prefix, attack, tips in KB:
                if f.id.startswith(prefix):
                    f.attack = f.attack or attack
                    f.tips = f.tips or list(tips)
                    break
        if f.severity == "info" and not f.attack:
            f.attack = ""
        playbook.apply(f, target)
    return findings
