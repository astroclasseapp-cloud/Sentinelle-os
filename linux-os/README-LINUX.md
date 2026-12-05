# Sentinelle OS — version Linux (système bootable)

Un vrai système qui démarre sur un PC : **noyau Linux 6.12 compilé depuis le code source officiel**
(github.com/torvalds/linux), puis Sentinelle OS (bureau + antivirus + 10 outils de cybersécurité) en plein écran.

## Ce que c'est, honnêtement
- **Le noyau** : Linux, compilé tel quel avec `kernel.config` (aucune modification du code source).
- **Autour du noyau** : un noyau seul ne suffit pas, il faut des programmes de base, Python/Tk et un serveur d'affichage X.
  Ils viennent des paquets **Ubuntu 24.04** (installés avec debootstrap). Pas de Debian « remix » complet : un système minimal
  (~600 Mo décompressé, ISO ~135 Mo).
- **Sentinelle OS** : ton code (Python/Tkinter). Il sert de bureau : pas de GNOME/KDE.
- Système **live** : il tourne en mémoire, rien n'est installé sur le disque ; tout est perdu à l'extinction
  (les réglages, la quarantaine, les journaux de preuves aussi : branche une clé pour les copier avant d'éteindre).
- Tu es connecté en **root** (nécessaire pour le pare-feu, les processus…). Ne l'utilise pas comme PC de tous les jours.

## Fabriquer l'ISO
- **Depuis ton téléphone** : mets le projet dans un dépôt GitHub, onglet *Actions* → *Construire Sentinelle OS (ISO)* → *Run workflow*.
  Au bout de ~1 h tu télécharges `sentinelle-os-iso` (l'ISO).
- **Sur un PC Linux / une machine virtuelle** : `sudo bash linux-os/build_linux_os.sh` (≈45 min, ≈15 Go libres).

## Démarrer
- **Machine virtuelle** (le plus simple) : VirtualBox / VMware / QEMU → nouvelle VM Linux 64 bits, 2 Go de RAM minimum,
  insère l'ISO comme CD, démarre. UEFI et BIOS fonctionnent.
- **Clé USB** : Rufus (mode « DD ») ou Balena Etcher, puis démarre le PC dessus (touche de boot F12/Échap…).
  Secure Boot doit être désactivé (le noyau n'est pas signé).
- Clavier AZERTY par défaut. Réseau automatique (DHCP, câble ou VM) ; **pas de Wi-Fi** dans cette version.

## Testé / pas testé
Testé ici dans QEMU : démarrage BIOS (CD) et UEFI, bureau, clavier, réseau DHCP, **redémarrage et extinction réels**,
et un auto-diagnostic **dans le système démarré** (10/10) : processus, détection EICAR, quarantaine, connexions,
audit de config, pare-feu nftables, leurres + jeton d'appât, scanner réseau limité au privé.
**Pas testé** : du vrai matériel (cartes graphiques, Wi-Fi, souris tactiles…), VirtualBox/VMware, clés USB réelles.
Le noyau inclut les pilotes courants (virtio, Intel/AMD de base via écran simple « simpledrm »/framebuffer) ; une carte
graphique récente peut s'afficher en basse résolution. Dis-moi ce qui ne marche pas.

## Menu de démarrage
1. Sentinelle OS · 2. mode diagnostic (messages du noyau) · 3. auto-diagnostic puis extinction (résultats sur l'écran série / console).

## Limites Windows → Linux
Les fonctions propres à Windows (Defender, registre, tâches planifiées, journaux Windows) sont remplacées par leurs
équivalents Linux (autostart XDG, services systemd, nftables, journald, sysctl). Le blocage « par programme » n'existe pas
sous Linux : Sentinelle bloque les adresses auxquelles le programme est connecté.
