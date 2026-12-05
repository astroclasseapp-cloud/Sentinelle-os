# Sentinelle OS 1.2

**Nouveau : version Linux bootable (ISO) — voir `linux-os/README-LINUX.md`.**

## Bureau Windows + Sentinelle 0.9 (antivirus)

## Sentinelle OS : un « OS logiciel » avec Sentinelle comme première appli

**Ce que c'est :** un environnement de bureau écrit en Python/Tkinter qui tourne **sur Windows**
(comme un i3/Arch en plein écran) : démarrage en console, connexion, barre du haut avec
4 espaces de travail, fenêtres flottantes ou en mosaïque, lanceur, terminal, et Sentinelle
intégré dans une fenêtre.
**Ce que ce n'est pas :** un vrai système d'exploitation. Il n'a ni noyau, ni pilotes, ni
démarrage propre ; il ne remplace pas Windows et ne s'installe pas sur un PC vide. L'animation
de démarrage est décorative (seuls le CPU, la mémoire et la version de Python affichés sont réels).

Lancer : `python sentinelle_os.py` (options : `--windowed`, `--fast`, `--no-autostart`) ou
fabriquer l'exe avec `build_os_windows.bat` → `dist\SentinelleOS.exe`
(clic droit → Exécuter en tant qu'administrateur pour toutes les fonctions de Sentinelle).

Applis : **Sentinelle** (antivirus, ouvert au démarrage), **Terminal** (sosh : ls, cd, cat, grep, ps, kill,
neofetch, `av scan CHEMIN`…), **Fichiers** (jamais d'exécution ; bouton « Analyser »), **Moniteur**
(CPU/mémoire/processus), **Éditeur**, **Réglages** (mot de passe facultatif, autostart, mosaïque), **À propos**.

Raccourcis : Alt+Espace / F1 lanceur · Alt+Entrée terminal · Alt+1…4 (ou Alt+←/→) espaces ·
Alt+Ctrl+1…4 envoyer la fenêtre · Alt+J/K fenêtre suivante/précédente · Alt+T mosaïque · Alt+F agrandir ·
Alt+Q fermer · Alt+L verrouiller · F11 plein écran.

Limites à connaître : le mot de passe ne protège que l'écran de connexion de l'OS (pas Windows) ;
les fenêtres secondaires de Sentinelle (dialogues, rapports) s'ouvrent comme de vraies fenêtres
Windows ; le code propre à Windows n'a pas été exécuté sur Windows ici (tests sous Linux) ;
dans l'exe, la barre des tâches Windows reste masquée en plein écran (F11 pour en sortir).

Ajouter une appli : un `AppManifest` dans `sos/apps/__init__.py` + une classe Tk qui prend
`(parent, ctx)`.

### Nouveau en 1.1 : arrière-plan, notifications et 10 outils de cybersécurité

**Arrière-plan.** `SentinelleOS.exe --background` (ou Réglages → « Lancer avec Windows », qui crée la clé
`HKCU\...\Run` « SentinelleOS ») démarre sans fenêtre : l'IA Sentinelle surveille et décide seule ; en cas
d'action importante, d'erreur ou de fichier à examiner, une **notification** apparaît (zone de notification
Windows). Fermer la fenêtre la réduit dans la zone de notification (clic droit : Ouvrir / Quitter). Les
notifications sont filtrées (doublons 10 min, 6 par minute max). Si un mot de passe est défini, la fenêtre se
reverrouille à la réouverture.

**10 outils (tous défensifs, sur TES machines) :** Scanner réseau (réseau local privé uniquement, IPv4 RFC 1918 ;
les adresses publiques sont refusées) · Intégrité (empreintes SHA-256, détecte ajouts/suppressions/modifications) ·
Inspecteur (analyse statique d'un fichier : entropie, PE, chaînes, extension trompeuse ; rien n'est exécuté) ·
Journaux Windows (rafales d'échecs, comptes créés, journal effacé…) · Mots de passe (audit hors ligne + générateur) ·
Labo CTF (8 défis d'entraînement) · Audit de code (cherche secrets, injections, pickle, crypto faible… dans TON code ;
c'est l'outil « chercher les failles d'un logiciel ») · Connexions + pare-feu · Durcissement (audit de config Windows) ·
**Leurres** (défense).

**Leurres : ce que ça fait vraiment.** Faux services SSH/FTP/Telnet/web qui **font perdre du temps** aux scanners
(réponses goutte-à-goutte), faux fichiers « appâts » contenant des **jetons uniques** (si un jeton est utilisé sur le
faux site, on sait quel fichier a fuité), **blocage automatique** de l'adresse dans le pare-feu Windows (droits
administrateur ; jamais pour une adresse locale/privée par défaut), et un **journal de preuves chaîné** (SHA-256) dont
toute altération est détectée, avec un rapport à remettre à un hébergeur ou aux autorités. **Il n'y a aucune
contre-attaque** : rien n'est envoyé vers l'ordinateur de l'intrus, ce serait illégal. Les leurres ouvrent des ports
sur ton PC : consentement demandé, écoute locale par défaut (décoche pour le réseau local). Ils ne remplacent pas un
pare-feu et ne protègent pas contre une attaque ciblée ; ils attrapent surtout les scanners automatiques.

**Honnêteté :** la zone de notification, le démarrage avec Windows, le pare-feu et les journaux n'ont **pas** été
exécutés sur Windows (tests sous Linux, les parties Windows sont isolées). Dis-moi ce qui plante.

---

# Sentinelle 0.9

## Nouveautés 0.9 : neutralisation, protection et IA Cerbère

Pour obtenir `Sentinelle.exe` : double-clique sur `build_windows.bat` (Python 3.10+
installé avec « Add python.exe to PATH »). Pour que Sentinelle puisse supprimer les
fichiers verrouillés, lance ensuite `dist\\Sentinelle.exe` par clic droit
« Exécuter en tant qu'administrateur ».

- **Neutralisation** (remplace l'ancienne quarantaine qui laissait l'original) :
  vérifie l'empreinte, fige puis arrête les processus liés au fichier, désactive son
  démarrage automatique (avec sauvegarde, rétablissable), garde une copie chiffrée,
  puis supprime l'original (nouvelles tentatives, récupération des droits, renommage,
  sinon suppression au redémarrage). Chaque étape est affichée dans un rapport.
  Jamais sur Windows, Defender, Sentinelle, les liens, les chemins réseau.
- **Onglets** : scan, protection (surveillance en direct, leurres anti-rançongiciel,
  mode panique, fichier test EICAR), processus, démarrage, réseau (connexions,
  blocage pare-feu), quarantaine, système (audit, Defender), outils.
- **Autopilote IA « Cerbère »** (onglet ia = rapport/débogage) : démarre seul avec le
  programme (sous Windows), surveille les fichiers, les programmes lancés, le démarrage
  automatique et Defender, fait une patrouille toutes les 30 min (analyse complète au bout
  de ~20 min puis toutes les 24 h) et agit sans rien demander. Il distingue le normal du
  suspect avec un score expliqué (emplacement, nom imposteur, commande cachée, document qui
  lance un interpréteur, connexion Internet) et la signature numérique (programme signé =
  de confiance). Modes : observation / prudent / équilibré (défaut) / offensif.
  Certitude (signature locale, verdict AMSI, fichier test) : neutralisation complète.
  Simple soupçon : actions réversibles (geler, couper le réseau, désactiver un démarrage
  avec sauvegarde). S'il agit trop (12 actions en 5 min) il se met en pause. Boutons :
  annuler les actions, approuver (faux positif), patrouille maintenant.
  Ce n'est pas une IA générative ni un nuage et il ne détecte pas « tous » les virus.
- **Nouvelles détections** : noms trompeurs, exécutables déguisés en images,
  code encodé en base64, PDF actifs, notes de rançon, vol de mots de passe, etc.
- La protection en direct vérifie toutes les 2 s : elle réagit après coup et ne peut
  pas empêcher un premier lancement. Garde Microsoft Defender activé.
- Teste avec le fichier EICAR (onglet protection), jamais avec de vrais virus sur ton PC.

# Sentinelle

Sentinelle est un prototype Windows d'analyse locale à la demande, écrit en
Python 3.10+ sans dépendances externes. L'interface graphique utilise Tkinter
et le moteur parcourt les dossiers en parallèle (4 workers maximum par défaut,
jusqu'à 16 si tu le règles), sans suivre les liens, avec des lectures par blocs
de 1 Mio.

## Nouveautés 0.2 (ancien)

- boutons « Analyser tout le PC », « Rapide », « Actifs + démarrage » et « Defender » ;
- analyse de la structure des exécutables, des raccourcis `.lnk` et des macros Office ;
- nouvelles règles locales (sauvegardes supprimées, Defender désactivé, etc.) ;
- mise à jour des signatures depuis MalwareBazaar (menu Outils, Auth-Key gratuite).
  Seule cette fonction contacte Internet ; aucun fichier n'est envoyé ;
- thème sombre inspiré d'un terminal.

Pour fabriquer l'exécutable : double-clique sur `build_windows.bat`.

## Lancer l'application

```text
python app.py
```

Choisissez un dossier ou des fichiers, puis lancez l'analyse. L'application
propose aussi une analyse rapide, la pause et l'annulation, et le moteur :

- calcule le SHA-256 de chaque fichier et consulte une liste locale facultative;
- détecte le fichier de test inoffensif EICAR;
- applique des heuristiques explicables aux scripts, aux extensions trompeuses
  et à quelques indicateurs statiques dans les exécutables PE Windows;
- peut inspecter les archives ZIP et documents basés sur ZIP sans extraire leurs
  fichiers, avec des limites de taille, de nombre d'entrées et de ratio;
- peut soumettre des échantillons de scripts à AMSI sur Windows;
- conserve un cache local, un historique SQLite, des exclusions et permet
  d'exporter le rapport JSON;
- garde les réglages par utilisateur et propose les profils Rapide, Équilibré,
  Approfondi et Personnalisé;
- prend en charge des règles locales JSON à correspondance littérale bornée
  (ce n'est pas YARA), avec filtrage des alertes par couche, gravité et texte;
- propose un journal local à rétention limitée, un diagnostic, un inventaire
  Windows en lecture seule et une vérification d'état Authenticode;
- peut importer une base SHA-256 hors ligne après vérification d'une empreinte
  fournie séparément, et peut planifier une analyse quotidienne Windows;
- offre une surveillance périodique optionnelle sur un dossier sélectionné;
- ajoute le Radar de mutations en cascade (RMC), score local et explicable
  fondé sur le volume récent de créations, modifications et suppressions;
- affiche aussi les fichiers illisibles au lieu de ne montrer qu'un compteur
  d'erreurs; la progression est actualisée même sur les petits scans;
- permet de choisir le nombre de workers (Auto ou 1 à 16), avec une limite
  stricte pour éviter une création illimitée de threads;
- indique pour chaque signal la couche de détection et un score heuristique
  indicatif (ce score n'est pas une probabilité);
- propose une quarantaine chiffrée avec DPAPI, une restauration vérifiée par
  SHA-256 et une suppression explicitement confirmée;
- peut ajouter une commande d'analyse au menu contextuel de l'Explorateur.

AMSI est désactivable et n'est pas une protection à l'exécution. Aucun fichier
n'est envoyé sur Internet. La quarantaine ne stoppe pas un processus déjà lancé.
Quand AMSI est activé, les scripts et types d'archives reconnus sont réanalysés
plutôt que servis depuis le cache, afin de solliciter à nouveau le fournisseur
antimalware local.

La surveillance de dossiers utilise un sondage périodique en espace utilisateur
toutes les 30 secondes, avec une limite de 20 000 fichiers. Au démarrage, tu peux
choisir d'analyser aussi les fichiers déjà présents; les changements suivants
sont classés comme créations, modifications ou suppressions. Elle peut manquer
des changements très rapides et ne bloque pas un lancement. Le RMC ne lit pas le
contenu des fichiers et ne bloque, ne supprime ni ne met rien en quarantaine;
son score est un signal à vérifier, pas une preuve d'infection. La tâche planifiée
est quotidienne et lance un scan non interactif; son résultat est conservé dans
l'historique et le journal local. L'import d'une base n'authentifie pas son
éditeur : l'empreinte doit venir d'un canal de confiance distinct. Authenticode
indique l'état de signature, pas l'innocuité d'un fichier.

## Créer un exécutable Windows

Sur Windows, installe Python 3.10+ avec l'option d'ajout au `PATH`, puis ouvre un
terminal dans le dossier du projet :

```text
python -m pip install pyinstaller
build_windows.bat
```

Le résultat est `dist\Sentinelle.exe`. Pour l'installer dans le menu contextuel
de l'Explorateur pour ton compte Windows, après la compilation :

```text
python install_context_menu.py install --executable dist\Sentinelle.exe
```

Pour retirer les entrées du menu :

```text
python install_context_menu.py uninstall
```

Une analyse planifiée peut aussi être lancée manuellement depuis un terminal :

```text
python app.py --scheduled-scan "C:\Users\Public\Documents"
```

Le menu peut aussi être utilisé sans `.exe` en lançant
`python install_context_menu.py install`. PyInstaller produit un exécutable autonome
pour Windows, mais ne le signe pas. Windows SmartScreen ou certains antivirus
peuvent afficher un avertissement pour un binaire non signé; ne désactive pas
Microsoft Defender pour le contourner. Une diffusion publique nécessite une
signature de code et une vérification dédiée.

## Signatures SHA-256 personnelles

Le fichier `signatures.json` accepte les empreintes exactes que tu souhaites
surveiller :

```json
{
  "sha256": [
    "0000000000000000000000000000000000000000000000000000000000000000"
  ]
}
```

Le hash nul est un exemple de format, pas une signature de malware. Remplace-le
par une empreinte connue à surveiller ou laisse la liste vide. Cette liste n'est
pas une base antivirus fournie et ne détecte pas automatiquement les malwares
inconnus.

L'historique est enregistré dans `%LOCALAPPDATA%\\Sentinelle\\history.sqlite3`.
L'analyse des archives est bornée à 64 Mio par archive, 512 entrées, 20 Mio par
membre et 100 Mio décompressés au total. Les archives dépassant ces limites sont
signalées comme partiellement analysées, jamais comme automatiquement infectées.
Les archives imbriquées ne sont pas analysées récursivement.

## Tests

```text
python -m unittest discover -s tests -v
```

## Limites importantes

Sentinelle est un prototype pédagogique, pas un antivirus certifié et ne
remplace pas Microsoft Defender ou une suite commerciale. Il n'offre pas de
blocage avant exécution, de surveillance temps réel garantie, de pilote noyau, de
protection anti-rançongiciel, d'analyse mémoire, de détection cloud, de base de
signatures de menaces maintenue, ni de désinfection. AMSI analyse uniquement le
contenu des scripts rencontrés lors d'un scan, sans intercepter leur
exécution. L'inspection PE et les heuristiques peuvent produire des faux
positifs; les archives au-delà des
limites configurées sont signalées mais pas entièrement inspectées. Les macros
Office et les formats d'archive imbriqués ne sont pas désassemblés. Vérifie les
alertes avant toute action et garde Microsoft Defender activé.
