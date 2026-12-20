# Démarrage communautaire

[English](community-quickstart.md) | [Français](community-quickstart.fr.md)

[Installer la préversion Linux fixe community-linux-bc8103a934ad-preview.1 : commande vérifiée pour une démo ou un nouveau kit de production](community-install.fr.md)

[**Essayer une démo autonome**](#essayer-une-démo-autonome) · [**Préparer un kit Linux**](#préparer-un-kit-linux)

## Essayer une démo autonome

Il vous faut Git et un Docker Engine existant avec Compose v2. Depuis un nouveau clone :

```bash
git clone https://github.com/alebgl77/open-shadow-ai.git
cd open-shadow-ai
docker compose -f docker-compose.demo.yml up --build -d
```

Ouvrez [http://127.0.0.1:8080](http://127.0.0.1:8080). Seul le frontend maintenu s’exécute sur un réseau bridge dédié, avec une publication limitée à `127.0.0.1:8080`. Aucun tenant n’est configuré ; `connect-src 'none'` bloque les connexions API du navigateur et les routes `/api` renvoient 404. La construction télécharge des images publiques, des paquets npm et des entrées de sécurité. À l’exécution, des données fictives couvrent neuf types de sources, les usages, la gouvernance et la cartographie, sans backend, stockage, collecteurs, clés ni compte réel. Ce parcours illustre l’interface ; il ne valide ni ingestion, ni débit, ni interopérabilité avec des fournisseurs réels.

Les liens directs, rechargements et sorties de la démo restent autonomes. La commande de réinitialisation restaure les données fictives ; les modifications sont perdues au rafraîchissement. Depuis la racine du dépôt, arrêtez uniquement ce projet de démo :

```bash
docker compose -f docker-compose.demo.yml down
```

Pour l’alternative Node, utilisez **Node.js 22.22.2+ (22.x)** et partez de la racine du même clone :

```bash
cd frontend
npm ci
npm run demo
```

Ouvrez l’adresse locale `/demo` affichée. Ce serveur de démo dédié ne possède pas de proxy API ; arrêtez-le avec Ctrl+C. Revenez à la racine du dépôt avant le parcours Linux ci-dessous.

## Préparer un kit Linux

La préparation nécessite **Linux**, Git **2.45+**, Python **3.12+** avec `venv` et un terminal interactif. Docker sera nécessaire pour construire et activer les services. Depuis la racine du dépôt, installez explicitement la petite dépendance de préparation verrouillée par empreintes, puis lancez l’assistant :

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --no-deps --only-binary=:all: -r requirements/community.lock
.venv/bin/python scripts/community-setup.py --output "$HOME/shadai-production" --lang fr
```

`requirements/community.lock` contient uniquement les empreintes existantes de **PyYAML 6.0.3**. La commande pip explicite télécharge cette dépendance publique ; l’assistant n’installe jamais de paquet et n’effectue aucun appel réseau. Si le Python choisi dispose déjà de PyYAML, le point d’entrée est `python3 scripts/community-setup.py --output "$HOME/shadai-production" --lang fr`. L’anglais est la langue par défaut ; `--lang fr` sélectionne le français. L’option `--source-tree /chemin/absolu/du/depot` permet de choisir un autre clone Git revu. L’aide `python3 scripts/community-setup.py --help` est accessible sans installer le backend.

Choisissez **nouvelle** pour une nouvelle installation ou **existante** pour conserver une installation. Une nouvelle installation génère un UUID propre à Open Shadow AI : ce n’est **pas** un UUID de tenant Netskope ou Zscaler. Fournissez l’identifiant stable du déploiement, le DNS de l’application, le DNS distinct de l’entrée Zscaler et l’origine HTTPS Netskope. Les deux fournisseurs sont actuellement requis. Les questions avancées facultatives couvrent les identifiants de collecteurs/site/flux, l’instant UTC epoch initial, les autorités de certification publiques et le sous-réseau privé `/24` avec ses adresses. Aucune clé, aucun mot de passe ni certificat privé ne sont demandés.

L’assistant valide les paramètres publics et les présente avant confirmation, puis crée un **nouveau** kit scellé. Un répertoire de sortie existant est refusé. Il n’installe pas Docker, ne change ni pare-feu ni systemd, n’obtient aucun certificat, n’enrôle aucun collecteur et ne démarre aucun service. Conservez le fichier public `config/production.json` pour les mises à niveau. Pour une modification manuelle, éditez une copie de cette entrée publique située hors du kit scellé, puis préparez un nouveau kit ; ne modifiez pas les fichiers générés.

Pour une installation existante, chargez sa configuration publique et choisissez **existante** :

```bash
.venv/bin/python scripts/community-setup.py \
  --from-config "$HOME/shadai-production/config/production.json" \
  --output "$HOME/shadai-production-next" --lang fr
```

L’UUID d’installation et les paramètres publics avancés sont conservés, y compris les associations d’applications existantes. Préservez l’identifiant du déploiement, les identités de collecteurs/site/flux et la fenêtre de collecte avec leur état existant. Une liste `declared_applications` non vide nécessite [l’environnement complet du projet verrouillé par empreintes (en anglais)](production-delivery.md#python-locks) ; si celui-ci est indisponible, la vérification des dépendances refuse avant les questions et ne supprime jamais les associations.

Suivez ensuite le [guide Linux de production (en anglais)](linux-production.md) : fournissez certificats et clés du core, effectuez les contrôles et constructions documentés, démarrez le core, créez les enrôlements à périmètre restreint, fournissez les clés CASB distinctes, puis contrôlez et activez les collecteurs. Ces actions restent à la charge de l’opérateur ; préparer un kit ne valide ni la connectivité d’un tenant ni la capacité de production.
