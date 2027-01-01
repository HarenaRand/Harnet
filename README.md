# Harnet

Backend de monitoring réseau pour un poste personnel, développé sous Linux.
Python **3.13 minimum**, version utilisée pour valider cette première étape.

## État actuel

Le projet contient la structure du paquet, les contrats métier et les outils de
développement. La CLI affiche l'aide et la version : **elle ne capture pas encore
de trafic**. La capture libpcap et le résolveur psutil seront ajoutés aux étapes
suivantes, sans interface graphique, stockage ni API pour le moment.

## Installation et commandes

Depuis la racine du dépôt, sans privilèges administrateur :

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/harnet --help
.venv/bin/harnet --version
.venv/bin/python -m harnet.cli --help
```

Si `python3` désigne déjà Python 3.13 ou une version plus récente, il peut remplacer
`python3.13`. L'installation des dépendances nécessite l'accès à un index Python.

```sh
.venv/bin/python -m pytest
.venv/bin/python -m ruff check .
.venv/bin/python -m ruff format --check .
```

`psutil` est déclaré pour le futur résolveur. Aucun accès système ni import de
psutil n'est nécessaire au cœur métier. Le binding libpcap et sa dépendance système
seront sélectionnés et documentés après l'essai technique de l'étape 3.1 ; aucune
dépendance de capture n'est encore installée par le projet.

## Organisation

```text
src/harnet/
  core/             modèles, identité, contrats, horloge
  platform/linux/   emplacement des futurs adaptateurs de collecte
  cli/              point d'entrée de la ligne de commande
tests/              tests reproductibles sans capture ni privilèges
todos/linux-core.md liste de tâches du noyau Linux
```

## Contrats du noyau

- Une clé de flux contient l'interface, la famille IP, le protocole et les
  extrémités locale/distante. Elle est commune aux deux sens ; le sens entrant ou
  sortant est porté par chaque observation de paquet.
- Une observation ne contient pas de payload. `ip_bytes` représente la longueur
  IP originale observée, en-têtes compris, et non la taille du buffer capturé.
  Les retransmissions sont comptées. Les paquets indécodables et les pertes seront
  des mesures distinctes, pas de fausses observations avec une longueur nulle.
- L'identité d'une instance de processus combine PID et date de démarrage UTC.
  Deux processus partageant un PID à des dates différentes restent distincts.
- Le regroupement initial d'applications utilise le chemin absolu exact fourni
  pour l'exécutable (`exe:<chemin>`), sans lecture de fichier ni résolution de
  symlink. Deux chemins distincts restent distincts ; une mise à jour conservant
  le même chemin conserve le même identifiant. Le nom affiché est le nom de
  fichier, pas une identité. Le regroupement par `.desktop` viendra plus tard.
- Sans chemin d'exécutable absolu exploitable, l'application reste
  **« Applications inconnues »**, identifiant réservé `unknown`, même si le PID
  est disponible. Aucun regroupement approximatif par nom de processus.
- Une résolution renvoie soit un processus fiable, soit une raison explicite
  (aucune correspondance, ambiguïté, permissions, processus disparu, identité
  incomplète). Les octets non attribués devront rester inclus dans les totaux.
- Les compteurs sont des instantanés non négatifs. Le calcul des fenêtres et des
  débits sera développé dans l'agrégateur, pas dans ces modèles.

`PacketSource` définit une lecture avec délai maximal et une fermeture idempotente.
`ConnectionResolver` définit le rafraîchissement de l'index et la résolution d'un
flux. Ces interfaces utilisent `typing.Protocol` pour permettre des adaptateurs
et des doubles de test sans dépendance système dans le cœur.

`ObservationTime` conserve deux mesures : une date avec fuseau, normalisée en UTC
pour les exports, et des nanosecondes monotones pour les durées et expirations.
La valeur monotone n'est comparable que dans le contexte de la même horloge
d'exécution ; elle ne sert pas d'identifiant persistant entre redémarrages.
`SystemClock` fournit ces mesures et peut être remplacée dans les tests.

## Validation de la préparation

Les tests portent sur les familles IP, l'identité des processus et applications,
les inconnus, la normalisation UTC et les invariants des modèles. Ils ne valident
pas encore la précision de collecte, l'attribution réelle ni les performances.

La préparation a été vérifiée sous Python 3.13.9 avec pytest 8.4.2, Ruff 0.12.0,
psutil 7.0.0 et setuptools 80.9.0. Dans l'environnement de développement fourni,
ces outils étaient déjà présents : la vérification locale utilise un venv avec
`--system-site-packages` et une installation éditable avec `--no-index` et
`--no-build-isolation`. Ruff a été exécuté avec le Python de l'environnement
fourni, son binaire n'étant pas recopié dans le venv partagé.
La procédure d'installation normale ci-dessus crée un
environnement isolé ; son téléchargement depuis un index reste à vérifier.
