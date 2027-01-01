# Harnet

**Backend de monitoring réseau pour un poste de travail personnel, développé en
Python sous Linux.** Le projet vise le suivi du trafic par application, avec des
débits en direct et un historique local. Le trafic dont l'application ne peut pas
être identifiée restera visible dans « Applications inconnues ».

La collecte utilise libpcap, sans dépendre de vnstat, nethogs ou iftop. Le code
propre à Linux est séparé du cœur métier pour préparer un futur portage Windows.
Le [README anglais](README.md) est conservé séparément ; ce document décrit l'état
atteint après les étapes **3.3 et 3.4**.

## Fonctionnalités disponibles

- Capture sur une interface sélectionnée, sans mode promiscuité, avec une file
  de transfert bornée et des statistiques de pertes.
- Lecture de PCAP locaux et tests reproductibles avec des paquets synthétiques.
- Décodage Ethernet, VLAN, IP brut et Linux cooked capture SLL/SLL2.
- Lecture des en-têtes IPv4, IPv6, TCP et UDP, ainsi que des extensions IPv6 prises
  en charge.
- Détermination du sens entrant/sortant lorsque les informations disponibles le
  permettent ; conservation séparée du trafic au sens indéterminé.
- Comptage des octets IP observés, avec raisons explicites pour les fragments,
  troncatures, formats non pris en charge et paquets malformés.
- Sonde CLI affichant un bilan JSON à la fin de l'observation.

L'attribution réelle aux processus avec psutil, l'agrégation par application et
par période, le stockage, l'API et l'interface graphique restent à développer.
Un flux TCP/UDP reconnu n'est donc pas encore une application identifiée.

## Installation

Prérequis : Linux, **Python 3.13 ou plus récent** et la bibliothèque système
**libpcap**. Sur Debian/Kali, son paquet s'appelle généralement `libpcap0.8t64`
ou `libpcap0.8` selon la version de la distribution.

Depuis la racine du projet :

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/harnet --help
.venv/bin/harnet --version
```

`python3` peut remplacer `python3.13` s'il désigne une version compatible.
Le binding Python retenu est `libpcap==1.11.0b29`, une version bêta explicitement
figée pour le prototype. Il utilise la bibliothèque partagée du système, sans
compilation d'une extension par Harnet. Voir [l'évaluation du binding](docs/libpcap-evaluation.md).

## Observer une interface

Choisir une interface existante, par exemple `wlan0` ou `eth0` :

```sh
.venv/bin/harnet capture-probe --interface wlan0 --duration 5
```

La capture live nécessite les droits de capture réseau. Si le processus ne les
possède pas, utiliser un compte disposant de ces droits, par exemple :

```sh
sudo .venv/bin/python -m harnet.cli capture-probe --interface wlan0 --duration 5
```

Paramètres facultatifs :

```sh
.venv/bin/harnet capture-probe --interface eth0 --duration 10 --snaplen 128 --queue-size 512
```

Par défaut, la capture copie au plus **256 octets par trame**, le tampon natif fait
**2 Mio** et la file contient au plus **1024 trames**. Les erreurs sont envoyées sur
stderr. Un bilan JSON est envoyé sur stdout après la durée demandée ou un arrêt
par SIGINT/SIGTERM. Aucun contenu de paquet n'est affiché ou écrit dans un fichier.

La sonde n'est pas encore le tableau de bord par application ni une sortie de
statistiques chaque seconde.

## Convention de comptage

Le volume mesuré correspond à la longueur IP annoncée dans un en-tête de base
valide et compatible avec la longueur originale fournie par libpcap :

- **IPv4 :** champ `Total Length`, en-tête IPv4 compris.
- **IPv6 :** 40 octets d'en-tête de base + champ `Payload Length`, extensions
  comprises ; les jumbogrammes ne sont pas encore pris en charge.

Ces conventions suivent les définitions de [RFC 791](https://www.rfc-editor.org/rfc/rfc791)
et [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200).

Les en-têtes Ethernet, tags VLAN et octets de bourrage Ethernet sont exclus.
La taille du préfixe copié ne sert pas de compteur réseau : une trame tronquée peut
conserver une longueur IP mesurable si l'en-tête de base est disponible.

Chaque observation consommée passe une seule fois dans le comptage. Les paquets
identiques et retransmis comptent à nouveau : aucune déduplication par contenu
n'est appliquée. Les fragments comptent chacun leur propre longueur IP, en-tête
compris. Aucun réassemblage ni comptage supplémentaire du datagramme reconstitué.

Le **total IP** inclut aussi les protocoles dont le transport n'est pas décodé
(par exemple ICMP ou ESP), lorsqu'une longueur IP fiable est disponible. Ces
paquets ont une catégorie explicite « hors périmètre du décodage ». Un en-tête
TCP/UDP malformé n'efface pas une longueur IP de base déjà validée. En revanche,
un en-tête IP trop court ou incohérent ne produit pas de volume inventé.

## Lire le bilan JSON

Les compteurs de collecte sont conservés : `captured`, `consumed_frames`,
`truncated_frames`, `queue_dropped`, `shutdown_discarded` et `capture`.

| Champ de collecte | Signification |
| --- | --- |
| `captured` | Trames retournées au worker de capture |
| `consumed_frames` | Trames consommées et examinées par la sonde |
| `truncated_frames` | Trames consommées dont la longueur capturée est inférieure à l'originale |
| `queue_dropped` | Trames abandonnées lorsque la file est pleine |
| `shutdown_discarded` | Trames encore en attente abandonnées à l'arrêt |
| `capture.received` | Compteur de réception fourni par libpcap |
| `capture.dropped` | Pertes dans le tampon de capture signalées par libpcap |
| `capture.interface_dropped` | Pertes de l'interface, si exposées par la plateforme |

Les compteurs natifs ont la sémantique de libpcap et du système. Ils ne doivent pas
être assimilés automatiquement au nombre de paquets livrés à Python. Les
statistiques indisponibles pour la lecture offline valent `null`. Certaines
plateformes peuvent également retourner zéro pour un compteur matériel indisponible.

Le nouveau bloc `ip_accounting` contient :

| Champ | Signification |
| --- | --- |
| `frames` | Nombre de trames examinées, égal à `consumed_frames` |
| `total_ip` | Octets et paquets IP dont le sens est connu : `bytes_in`, `bytes_out`, `packets_in`, `packets_out` |
| `flow_ip` | Sous-ensemble correspondant aux observations TCP/UDP avec un flux et un sens reconnus |
| `direction_unknown_bytes` | Octets IP mesurables dont le sens reste indéterminé |
| `direction_unknown_packets` | Nombre correspondant de paquets IP |
| `unmeasured_frames` | Trames pour lesquelles aucun volume IP n'est retenu |
| `statuses` | Catégories exclusives de décodage, une par trame consommée |
| `reasons` | Raisons détaillées, une par trame consommée |

`flow_ip` est **inclus dans** `total_ip` : il ne faut pas additionner ces deux
blocs. Le volume IP mesuré complet vaut `total_ip.bytes_in + total_ip.bytes_out +
direction_unknown_bytes`. Aucun de ces compteurs ne mesure uniquement les données
utiles d'un téléchargement.

Les pertes de collecte sont distinctes des erreurs de décodage. La taille des
paquets perdus avant leur traitement n'est pas connue et n'est pas estimée.
`interface_snapshot_failures` indique le nombre de relevés d'interface indisponibles.

## Formats et cas particuliers

| Cas | Comportement |
| --- | --- |
| Ethernet (`DLT_EN10MB`, 1) | IPv4/IPv6 et jusqu'à deux tags VLAN ; bourrage exclu du volume IP |
| IP brut (12/101), IPv4 (228), IPv6 (229) | Lecture directe de l'en-tête IP |
| Linux SLL (113), SLL2 (276) | Lecture de l'en-tête cooked ; sens issu du type de paquet ; vérification de l'index SLL2 lorsqu'il est connu |
| Autres liaisons, cooked radiotap/Netlink/Frame Relay | Refus explicite, pas d'interprétation comme Ethernet |
| IPv4 avec options | Longueur d'en-tête variable respectée ; options non interprétées |
| IPv6 Hop-by-Hop, Routing, Destination Options, AH | Parcours borné à 16 extensions, avec contrôle des longueurs |
| Fragment IPv4 ou IPv6 | Volume IP conservé, aucun port ni flux supposé, raison `fragmented` |
| Fragment IPv6 atomique | Décodage du transport si l'en-tête complet est disponible |
| Jumbogramme IPv6 potentiel | Raison `unsupported_ipv6_jumbogram`, pas de faux total de 40 octets |
| TCP/UDP | Ports et longueurs d'en-tête vérifiés, aucun contenu applicatif analysé |
| Autres transports, ESP, tunnels IP | Volume de l'IP extérieure conservé ; pas de déchiffrement ou de décodage récursif |
| Troncature ou incohérence | Raison explicite ; comptage seulement si la longueur IP de base est déjà validée |

Le filtre de capture reste volontairement plus large que TCP/UDP pour conserver
les fragments et extensions IPv6. Il n'admet pas les trames non-IP ordinaires
comme ARP. Un format rejeté par le filtre n'arrive pas au décodeur et n'entre donc
pas dans ses compteurs.

## Sens du trafic et changements d'adresse

Le sens décrit la circulation sur l'interface sélectionnée. Les informations
SLL/SLL2 sont utilisées en priorité lorsqu'elles existent. Sur Ethernet, les
adresses MAC locales aident à déterminer le sens, puis les adresses IPv4/IPv6
locales sont consultées. Le multicast et le broadcast sont traités avec ces
informations de liaison. Un paquet IP brut multicast sans preuve de sens reste
indéterminé ; aucune direction n'est choisie arbitrairement.

Les adresses et l'index de l'interface sont relus au plus une fois par seconde.
L'historique conserve 16 relevés horodatés avec l'horloge monotone. Les observations
en attente utilisent le dernier relevé antérieur à leur horodatage de réception
par l'adaptateur ; un nouveau relevé n'est pas appliqué rétroactivement.

Une interface disparue ou un relevé en échec rend le contexte indisponible au lieu
de réutiliser indéfiniment ses anciennes adresses. Une observation plus ancienne
que l'historique conservé garde ses octets IP, avec un sens indéterminé.
La méthode reste limitée par l'intervalle de sondage et le temps passé dans le
tampon natif : elle ne connaît pas l'instant exact d'un changement d'adresse.

`lo` et le périphérique global `any` sont exclus de la capture. Les adresses IP
loopback sont également exclues du comptage. Pour un VPN, choisir soit l'interface
du tunnel, soit l'interface physique qui le transporte. Ne pas additionner leurs
compteurs : ils représentent des observations différentes d'un même échange,
avec éventuellement les en-têtes de tunnel. Le périmètre initial reste le poste
personnel, pas l'attribution du trafic transféré par un routeur ou un bridge.

## Limites de précision et confidentialité

GRO, GSO et TSO peuvent regrouper ou segmenter les paquets avant/après le point
d'observation. Les observations libpcap ne représentent donc pas nécessairement
les trames physiques telles qu'elles passent sur le câble. Voir la
[documentation du noyau sur les offloads](https://www.kernel.org/doc/html/latest/networking/segmentation-offloads.html).

Les checksums ne sont pas validés ici, car certaines vérifications ou écritures
sont déléguées au matériel. Les compteurs d'interface peuvent inclure d'autres
protocoles ou conventions de longueur. Un benchmark devra comparer des périmètres
et des couches équivalents plutôt qu'exiger une égalité brute.

Une longueur de capture fixe peut contenir un début de payload après les en-têtes.
Ces octets restent temporaires dans une file bornée, sont exclus du `repr` des
trames et ne sont ni interprétés comme contenu applicatif, ni exportés par la sonde.
Les observations décodées contiennent uniquement des métadonnées.

## Organisation et vérification

```text
src/harnet/
  core/
    models.py       flux, processus, applications, compteurs
    capture.py      trames brutes et statistiques de collecte
    collector.py    worker et file bornée
    decoder.py      décodage, statut et sens du trafic
    accounting.py   comptage IP en un seul passage
  platform/linux/
    pcap.py         capture libpcap et lecture PCAP
    interfaces.py   relevés temporels des adresses d'interface
  cli/              commande capture-probe
tests/              paquets synthétiques, comptage, interfaces et cycle de vie
todos/linux-core.md progression du noyau Linux
```

```sh
.venv/bin/python -m pytest
.venv/bin/python -m ruff check .
.venv/bin/python -m ruff format --check .
```

Dans le venv partagé fourni pour le développement, le binaire Ruff n'est pas
recopié : utiliser `python3 -m ruff` pour les deux dernières commandes. Un venv
isolé installé normalement évite cette particularité.

Les tests ordinaires utilisent des paquets synthétiques et des adresses de
documentation. Ils vérifient notamment les longueurs IPv4/IPv6, les deux sens,
les VLAN, les extensions, les fragments, les retransmissions, les erreurs et les
changements d'adresse. Un test fait passer un PCAP synthétique par la vraie
bibliothèque libpcap, le décodeur, puis le comptage.

Validation de cette étape sous Python 3.13.9 : **163 tests réussis, 1 test live
ignoré**, contrôles Ruff réussis et paquet wheel construit.

La validation live avec privilèges reste à effectuer sur le poste : l'essai
précédent était bloqué par l'authentification `sudo`. Pour l'activer explicitement :

```sh
sudo env HARNET_LIVE_INTERFACE=wlan0 .venv/bin/python -m pytest -m live -q
```

Ce test ne produit pas de trafic et n'écrit aucun paquet sur disque. Les mesures
de performances, l'écart avec une référence et l'attribution réelle aux processus
restent des validations ultérieures.
