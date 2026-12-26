# Offres de service possibles avec WebScan

Toutes exigent l'autorisation écrite du propriétaire du site, sauf le contrôle passif.

| Offre | Pour qui | Commande | Livrable |
|---|---|---|---|
| Contrôle flash (passif) | Prospect, signalement responsable | `webscan scan site.com --profile passive` | Aperçu sans test actif |
| Audit standard | PME, site vitrine | `webscan scan site.com --profile full --client "Nom" --format html,csv,pdf` | Rapport + plan d'action |
| Pentest applicatif automatisé | Application avec comptes | `webscan scan site.com --profile pentest --aggressive` | Rapport détaillé avec scénarios |
| Protection e-mail | Domaine qui envoie des e-mails | inclus dans les profils (SPF, DMARC, CAA) | Enregistrements DNS à publier |
| Contre-vérification | Après les corrections | `webscan compare avant.json apres.json` | Corrigés / restants / nouveaux |
| Surveillance mensuelle | Contrat d'entretien | planifier le scan, puis `compare` avec le mois précédent | Suivi mensuel |

Le PDF demande WeasyPrint (`pip install weasyprint`) ; sinon, imprimez le rapport HTML en PDF.
Un scan automatisé ne remplace pas un test d'intrusion manuel : dites-le au client.
