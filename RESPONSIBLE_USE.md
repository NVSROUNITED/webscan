# Usage responsable

WebScan est destiné à aider les propriétaires et administrateurs de sites web à trouver et corriger leurs failles.

**Vous pouvez l'utiliser :**
- sur vos propres sites et serveurs ;
- sur des systèmes pour lesquels vous disposez d'une autorisation écrite (contrat de test d'intrusion, programme de bug bounty dont le périmètre l'autorise explicitement) ;
- sur des environnements de test locaux.

**Vous ne devez pas l'utiliser :**
- sur des sites tiers sans autorisation, même « pour voir » ;
- pour contourner les limites d'un programme de bug bounty (débit, périmètre) ;
- pour perturber la disponibilité d'un service.

**Modules sensibles (profils `pentest` et `deep`) :**
- La **découverte de contenu** et les **contrôles SSH / Telnet / FTP** n'interrogent que des services ; la tentative de connexion FTP anonyme et l'audit d'empreintes servent uniquement à démontrer un risque sur une cible autorisée.
- L'**audit d'empreintes** est strictement **hors ligne** et borné à une courte liste de mots de passe courants : il ne réalise aucune attaque par dictionnaire complète ni aucune force brute en ligne. N'auditez que des empreintes issues de vos propres systèmes ou d'une cible autorisée.
- L'**énumération des sous-domaines** (profil `deep`) est **limitée au seul domaine de la cible autorisée** : elle interroge les journaux publics de transparence des certificats et résout une liste de préfixes DNS sous ce domaine. Elle n'effectue **aucun balayage d'Internet** ni d'autres domaines. N'énumérez que des domaines que vous possédez ou êtes autorisé à tester ; la sonde HTTP qui suit ne vise que les sous-domaines de ce même domaine.
- Le profil **`deep`** est le plus intrusif (dictionnaires étendus, plus de requêtes) : réservez-le aux cibles pour lesquelles vous avez une autorisation claire et préférez un débit modéré (`--rate`).

Les auteurs déclinent toute responsabilité en cas d'usage illégal ou abusif. L'accès ou le maintien frauduleux dans un système de traitement automatisé de données est puni par la loi (France : art. 323-1 à 323-8 du Code pénal ; équivalents : Computer Misuse Act au Royaume-Uni, CFAA aux États-Unis).

## Signaler une vulnérabilité dans WebScan
Ouvrez un signalement privé via l'onglet *Security* du dépôt GitHub (« Report a vulnerability ») plutôt qu'une issue publique.
