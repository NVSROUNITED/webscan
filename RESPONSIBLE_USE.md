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

**Modules sensibles (profil `pentest`) :**
- La **découverte de contenu** et les **contrôles SSH / Telnet / FTP** n'interrogent que des services ; la tentative de connexion FTP anonyme et l'audit d'empreintes servent uniquement à démontrer un risque sur une cible autorisée.
- L'**audit d'empreintes** est strictement **hors ligne** et borné à une courte liste de mots de passe courants : il ne réalise aucune attaque par dictionnaire complète ni aucune force brute en ligne. N'auditez que des empreintes issues de vos propres systèmes ou d'une cible autorisée.

Les auteurs déclinent toute responsabilité en cas d'usage illégal ou abusif. L'accès ou le maintien frauduleux dans un système de traitement automatisé de données est puni par la loi (France : art. 323-1 à 323-8 du Code pénal ; équivalents : Computer Misuse Act au Royaume-Uni, CFAA aux États-Unis).

## Signaler une vulnérabilité dans WebScan
Ouvrez un signalement privé via l'onglet *Security* du dépôt GitHub (« Report a vulnerability ») plutôt qu'une issue publique.
