# Installer la préversion communautaire Linux

[English](https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/INSTALL.md) | [Français](https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/INSTALL.fr.md)

Utilisez la [préversion fixe community-linux-bc8103a934ad-preview.1](https://github.com/alebgl77/open-shadow-ai/releases/tag/community-linux-bc8103a934ad-preview.1) pour essayer la démo autonome ou préparer un **nouveau** kit de production. Ces commandes téléchargent et vérifient l'installateur avant de l'exécuter. Aucun clone du dépôt n'est nécessaire pour commencer.

## Avant de commencer

- Utilisez **Linux amd64 ou arm64**, **Python 3.12+** et un compte utilisateur ordinaire. N'exécutez pas ces commandes en root ou avec `sudo`.
- Disposez de Bash, de coreutils (`sha256sum`, `mktemp`, `stat`, `rm`, `timeout`) et de `curl`. L'installateur n'installe aucun paquet système.
- Autorisez les téléchargements HTTPS de fichiers publics. La démo télécharge aussi des images publiques, des paquets npm et des entrées de construction/sécurité ; la préparation de production télécharge les sources et le paquet public PyYAML verrouillé.
- Choisissez une **nouvelle** destination sous un répertoire parent existant et sûr, habituellement votre répertoire personnel. Une destination existante est refusée. Un chemin parent passant par un lien symbolique ou un répertoire accessible en écriture de manière non sûre est refusé.

Ces commandes utilisent le français. Le [guide anglais](https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/INSTALL.md) utilise `--lang en`.

## Essayer la démo

Il vous faut aussi un **Docker Engine existant avec Compose v2**, accessible depuis votre compte par le socket local `/var/run/docker.sock`. Le port **127.0.0.1:8080** doit être libre. Git et pip ne sont pas nécessaires pour ce mode.

Copiez le bloc entier dans un terminal :

```bash
env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C /bin/bash --noprofile --norc -c '
set -euo pipefail
umask 077
for tool in python3 curl sha256sum mktemp stat rm timeout; do command -v "$tool" >/dev/null || { printf "Missing prerequisite: %s\n" "$tool" >&2; exit 2; }; done
python3 -I -S -B -c "import os,sys; sys.exit(0 if sys.platform == \"linux\" and sys.version_info >= (3,12) and os.geteuid() != 0 else \"Linux, Python 3.12+, and a non-root account are required.\")"
tmp=$(mktemp /tmp/shadai-install.XXXXXXXXXX)
identity=""
cleanup() { if [ -n "$identity" ] && [ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp" 2>/dev/null)" = "$identity" ]; then rm -- "$tmp"; fi; }
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM
identity=$(stat -c "%d:%i:%u" -- "$tmp")
(
    ulimit -f 2048
    exec timeout --kill-after=2s 65s curl -q --proto "=https" --proto-redir "=https" \
        --tlsv1.2 --location --fail --silent --show-error --max-time 60 --connect-timeout 10 \
        --max-redirs 5 --max-filesize 2097152 --proxy "" --output "$tmp" \
        "https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/install-community.py"
)
[ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp")" = "$identity" ] || exit 2
printf "%s  %s\n" "73c43e24c0a477be5a6254ed906d1238fe72704e30156ebd73b74fdef6affdea" "$tmp" | sha256sum --check --status || { printf "Installer verification failed.\n" >&2; exit 2; }
python3 -I -S -B "$tmp" "$@"
' shadai-installer demo --lang fr
```

Ouvrez [http://127.0.0.1:8080](http://127.0.0.1:8080). Les fichiers locaux se trouvent dans **`$HOME/shadai-community-demo`**. L'interface utilise des données fictives, sans backend, collecteur ni compte de tenant. Elle ne valide ni ingestion réelle ni connectivité aux fournisseurs.

L'installateur crée un projet de démo distinct et affiche des commandes **Stop/remove** contenant les identifiants complets de son conteneur et de ses réseaux. Conservez et utilisez ces commandes, en supprimant le conteneur avant ses réseaux, pour arrêter uniquement cette installation. Le service Docker du système reste un prérequis à votre charge.

<details>
<summary><strong>Préparer plutôt un nouveau kit de production</strong></summary>

Il vous faut aussi **Git 2.45+**, les modules Python **`venv` et `ensurepip`**, ainsi qu'un **terminal de contrôle interactif**. Docker sera nécessaire pour l'activation ; cette commande de préparation ne l'utilise pas. Elle installe uniquement **PyYAML 6.0.3**, à partir de son paquet binaire verrouillé par empreintes, dans un environnement privé sous la nouvelle destination.

Préparez ces paramètres publics : un identifiant stable de déploiement, le DNS de l'application, un DNS distinct pour l'entrée Zscaler et l'origine HTTPS Netskope. Netskope et Zscaler sont tous deux requis. L'assistant génère un nouvel UUID d'installation Open Shadow AI, distinct des identifiants de tenant de vos fournisseurs. Vérifiez les paramètres avant confirmation. Ne saisissez aucune clé, aucun mot de passe ni certificat privé.

Copiez le bloc entier dans un terminal :

```bash
env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C /bin/bash --noprofile --norc -c '
set -euo pipefail
umask 077
for tool in python3 curl sha256sum mktemp stat rm timeout; do command -v "$tool" >/dev/null || { printf "Missing prerequisite: %s\n" "$tool" >&2; exit 2; }; done
python3 -I -S -B -c "import os,sys; sys.exit(0 if sys.platform == \"linux\" and sys.version_info >= (3,12) and os.geteuid() != 0 else \"Linux, Python 3.12+, and a non-root account are required.\")"
tmp=$(mktemp /tmp/shadai-install.XXXXXXXXXX)
identity=""
cleanup() { if [ -n "$identity" ] && [ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp" 2>/dev/null)" = "$identity" ]; then rm -- "$tmp"; fi; }
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM
identity=$(stat -c "%d:%i:%u" -- "$tmp")
(
    ulimit -f 2048
    exec timeout --kill-after=2s 65s curl -q --proto "=https" --proto-redir "=https" \
        --tlsv1.2 --location --fail --silent --show-error --max-time 60 --connect-timeout 10 \
        --max-redirs 5 --max-filesize 2097152 --proxy "" --output "$tmp" \
        "https://github.com/alebgl77/open-shadow-ai/releases/download/community-linux-bc8103a934ad-preview.1/install-community.py"
)
[ -f "$tmp" ] && [ ! -L "$tmp" ] && [ "$(stat -c "%d:%i:%u" -- "$tmp")" = "$identity" ] || exit 2
printf "%s  %s\n" "73c43e24c0a477be5a6254ed906d1238fe72704e30156ebd73b74fdef6affdea" "$tmp" | sha256sum --check --status || { printf "Installer verification failed.\n" >&2; exit 2; }
python3 -I -S -B "$tmp" "$@"
' shadai-installer prepare-production --lang fr
```

Lorsque **`status=prepared`** est affiché, le kit configuré se trouve dans **`$HOME/shadai-community-production/production`**. Ses paramètres publics sont dans **`$HOME/shadai-community-production/production/config/production.json`**. Conservez cette configuration pour les modifications et mises à niveau ultérieures.

L'assistant prépare uniquement des fichiers. Il ne démarre aucun service de production, n'obtient aucun certificat, ne crée aucun secret, n'enrôle aucun collecteur et ne contacte pas vos tenants. Suivez ensuite le [guide Linux d'activation en production (en anglais)](https://github.com/alebgl77/open-shadow-ai/blob/bc8103a934adb5c9ced4cfbc3dc03c2819390fc8/docs/linux-production.md) pour fournir certificats et clés du core, effectuer les contrôles et constructions documentés, puis enrôler et activer les collecteurs requis avec leurs clés distinctes. Votre environnement exige toujours ses propres contrôles de validation.

</details>

## Choisir un autre répertoire ou maintenir une installation

Pour choisir un autre emplacement, ajoutez `--directory "/chemin/absolu/du/nouveau-repertoire"` à la **fin** de la commande choisie, après `--lang fr`. Le parent doit déjà exister et la destination ne doit pas exister. Les chemins avec espaces sont acceptés entre guillemets. En production, le kit préparé se trouvera dans le sous-répertoire `production` de cette destination.

Cette commande accepte uniquement une nouvelle destination. Elle n'écrase ni ne reprend une installation, n'importe pas une configuration existante, n'installe pas Docker et n'utilise pas pip globalement. Pour les mises à niveau, les installations existantes et les paramètres avancés, suivez le [démarrage communautaire manuel](https://github.com/alebgl77/open-shadow-ai/blob/bc8103a934adb5c9ced4cfbc3dc03c2819390fc8/docs/community-quickstart.fr.md#préparer-un-kit-linux) et le [guide Linux de production (en anglais)](https://github.com/alebgl77/open-shadow-ai/blob/bc8103a934adb5c9ced4cfbc3dc03c2819390fc8/docs/linux-production.md). Après un échec, conservez la sortie et les éventuels identifiants de ressources pour examen ; ne relancez pas dans le même répertoire.

## Contenu de cette préversion

Il s'agit d'une préversion de distribution du composant **0.3.0**, dont les sources applicatives sont fixées à **`bc8103a934adb5c9ced4cfbc3dc03c2819390fc8`**. Le kit Linux archivé est **DRAFT — configuration requise** ; ses adresses d'exemple ne constituent pas une configuration déployable. L'assistant de nouvelle production crée un kit distinct à partir des paramètres confirmés. Sa préparation ne certifie ni interopérabilité avec les tenants ni capacité de production.

La version fixe fournit l'archive, la configuration publique d'exemple, l'installateur, ces instructions en anglais/français, le manifeste de distribution et `SHA256SUMS`. L'empreinte SHA-256 de l'archive est `c9ed3d8dadcf10af2c2ea510eca81429b7838c87ed9e96b90375b30e444d5998`. Les commandes ci-dessus contiennent l'empreinte SHA-256 exacte de l'installateur revu et utilisent l'URL de cette version précise.
