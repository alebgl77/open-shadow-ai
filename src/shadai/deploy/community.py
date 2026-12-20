"""Guided, offline preparation of the existing Linux production kit.

Only public deployment settings are requested. Provision credentials and start
services separately, following docs/linux-production.md.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import importlib
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import time
import unicodedata
import uuid
from pathlib import Path

from shadai.deploy import production
from shadai.deploy import production_control as control

MAX_LINE_BYTES = 1024
MAX_CONFIGURATION_BYTES = 65536
GUIDE_URL = "https://github.com/alebgl77/open-shadow-ai/blob/main/docs/linux-production.md"
TEXT = {
    "en": {
        "intro": ("Offline Linux kit preparation for Netskope and Zscaler. "
                  "Public settings only; never paste credentials."),
        "uuid": "The installation UUID belongs to Open Shadow AI, not Netskope or Zscaler. Preserve it on upgrades.",
        "mode": "Installation: type fresh or existing (cancel to stop): ",
        "existing": "Keep the existing project ID, installation UUID, collection window and scoped identities.",
        "tenant_id": "Existing Open Shadow AI installation UUID",
        "deployment_id": "Stable deployment/project ID",
        "public_host": "Application DNS name (for example console.example.org)",
        "zscaler_host": "Distinct Zscaler ingress DNS name (for example zscaler.example.org)",
        "netskope_origin": "Netskope HTTPS origin (for example https://tenant.example.org)",
        "netskope_start_epoch": "First collection window: positive UTC epoch seconds",
        "advanced": "Edit advanced public settings? [yes/no, default no]: ",
        "netskope_collector_id": "Netskope scoped collector ID", "netskope_site_id": "Netskope site ID",
        "zscaler_collector_id": "Zscaler scoped collector ID", "zscaler_feed_id": "Zscaler feed ID",
        "edge_subnet": "Private IPv4 /24 subnet", "edge_frontend_ip": "Frontend IPv4 address",
        "edge_api_ip": "API IPv4 address", "edge_tls_ip": "TLS edge IPv4 address",
        "use_core_ca": "Use an operator-provided public core CA?", "use_netskope_ca": "Use a public Netskope CA?",
        "review": "Review validated public settings (existing application mappings are preserved):",
        "confirm": "Create a NEW sealed kit with these settings? Type yes to confirm: ",
        "prepared": "Kit prepared; certificates, keys and collector enrollment still require operator steps.",
        "next": "After provisioning inputs and stopping legacy writers, run these commands manually:",
        "partial": ("If preparation was interrupted after confirmation, a private partial output may remain. "
                    "Keep it for review."),
        "dependency": "Install the pinned preparation dependency in a private environment, then rerun the wizard:",
        "backend": ("Existing application mappings require the full hash-locked project environment; "
                    "preserve the mappings."),
    },
    "fr": {
        "intro": ("Préparation hors ligne du kit Linux Netskope et Zscaler. "
                  "Paramètres publics uniquement, aucun secret."),
        "uuid": ("L'UUID d'installation appartient à Open Shadow AI, pas à Netskope ou Zscaler. "
                 "Conservez-le en mise à jour."),
        "mode": "Installation : saisir nouvelle ou existante (annuler pour arrêter) : ",
        "existing": ("Conservez l'identifiant du projet, l'UUID, la fenêtre de collecte "
                     "et les identifiants déjà utilisés."),
        "tenant_id": "UUID de l'installation Open Shadow AI existante",
        "deployment_id": "Identifiant stable du déploiement/projet",
        "public_host": "Nom DNS de l'application (exemple console.example.org)",
        "zscaler_host": "Nom DNS distinct de l'entrée Zscaler (exemple zscaler.example.org)",
        "netskope_origin": "Origine HTTPS Netskope (exemple https://tenant.example.org)",
        "netskope_start_epoch": "Début de collecte : secondes UTC epoch strictement positives",
        "advanced": "Modifier les paramètres publics avancés ? [oui/non, défaut non] : ",
        "netskope_collector_id": "Identifiant du collecteur Netskope",
        "netskope_site_id": "Identifiant du site Netskope",
        "zscaler_collector_id": "Identifiant du collecteur Zscaler", "zscaler_feed_id": "Identifiant du flux Zscaler",
        "edge_subnet": "Sous-réseau IPv4 privé /24", "edge_frontend_ip": "Adresse IPv4 du frontend",
        "edge_api_ip": "Adresse IPv4 de l'API", "edge_tls_ip": "Adresse IPv4 de l'entrée TLS",
        "use_core_ca": "Utiliser une autorité publique fournie pour le core ?",
        "use_netskope_ca": "Utiliser une autorité publique fournie pour Netskope ?",
        "review": ("Vérifiez les paramètres publics validés "
                   "(les associations d'applications existantes sont conservées) :"),
        "confirm": "Créer un NOUVEAU kit scellé avec ces paramètres ? Saisir oui pour confirmer : ",
        "prepared": "Kit préparé ; certificats, clés et enrôlement des collecteurs restent à fournir par l'opérateur.",
        "next": "Après avoir fourni les entrées et arrêté les anciens producteurs, exécutez manuellement :",
        "partial": ("Après confirmation, une interruption peut laisser une sortie privée incomplète. "
                    "Conservez-la pour examen."),
        "dependency": "Installez la dépendance verrouillée dans un environnement privé, puis relancez l'assistant :",
        "backend": ("Les associations existantes nécessitent l'environnement complet du projet verrouillé ; "
                    "conservez-les."),
    },
}


def _preflight_dependencies(config=None):
    try:
        importlib.import_module("yaml")
    except ImportError as exc:
        raise control.KitError("dependency_required") from exc
    if config is not None and config["declared_applications"]:
        try:
            importlib.import_module("shadai.engine.catalog_loader")
            importlib.import_module("shadai.engine.declared_applications")
        except ImportError as exc:
            raise control.KitError("backend_dependencies_required") from exc


def _path(value):
    path = Path(value)
    raw = str(path)
    if (len(raw.encode("utf-8")) > 4096 or ".." in path.parts
            or any(unicodedata.category(char).startswith("C") for char in raw)):
        raise control.KitError("invalid_path")
    return Path(os.path.abspath(path))


def _destination_parent(output):
    if output.name in ("", ".", ".."):
        raise control.KitError("invalid_path")
    descriptor = control.open_directory(output.parent)
    try:
        try:
            os.stat(output.name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return descriptor
        raise control.KitError("output_exists")
    except BaseException:
        os.close(descriptor)
        raise


class Prompts:
    def __init__(self, source, destination, lang):
        self.source, self.destination, self.text, self.lang = source, destination, TEXT[lang], lang

    def say(self, value):
        print(value, file=self.destination, flush=True)

    def line(self, prompt, default=None):
        suffix = f" [{default}]: " if default is not None else ": "
        print(prompt.rstrip(": ") + suffix, end="", file=self.destination, flush=True)
        value = self.source.readline(MAX_LINE_BYTES + 3)
        if not value:
            raise control.KitError("cancelled")
        terminated = value.endswith("\n")
        if terminated:
            value = value[:-1]
        if terminated and value.endswith("\r"):
            value = value[:-1]
        if any(unicodedata.category(char).startswith("C") for char in value):
            raise control.KitError("invalid_input")
        if len(value.encode("utf-8")) > MAX_LINE_BYTES:
            raise control.KitError("input_too_long")
        if not terminated:
            raise control.KitError("cancelled")
        if value.casefold() in {"cancel", "annuler"}:
            raise control.KitError("cancelled")
        if not value:
            if default is None:
                raise control.KitError("invalid_input")
            return default
        return value

    def yes(self, prompt, *, confirmation=False, default=False):
        choices = ("oui", "non") if self.lang == "fr" else ("yes", "no")
        value = self.line(prompt, default=choices[0] if default else choices[1]).casefold()
        if value in {"yes", "y", "oui", "o"}:
            return True
        if value in {"no", "n", "non"}:
            if confirmation:
                raise control.KitError("cancelled")
            return False
        raise control.KitError("invalid_input")


def _epoch(value):
    if not re.fullmatch(r"[0-9]+", value):
        raise control.KitError("invalid_input")
    return int(value)


def collect_configuration(prompts, existing=None):
    prompts.say(prompts.text["intro"])
    prompts.say(prompts.text["uuid"])
    choice = prompts.line(prompts.text["mode"]).casefold()
    modes = {"fresh": "fresh", "nouvelle": "fresh", "existing": "existing", "existante": "existing"}
    if choice not in modes:
        raise control.KitError("invalid_input")
    fresh = modes[choice] == "fresh"
    if fresh and existing is not None:
        raise control.KitError("configuration_mode_conflict")
    config = copy.deepcopy(existing if existing is not None else control.DRAFT_CONFIG)
    if fresh:
        config["tenant_id"] = str(uuid.uuid4())
        config["netskope_start_epoch"] = int(time.time())
    else:
        prompts.say(prompts.text["existing"])
        if existing is None:
            config["tenant_id"] = prompts.line(prompts.text["tenant_id"])
    for field in ("deployment_id", "public_host", "zscaler_host", "netskope_origin"):
        default = config[field] if existing is not None else ("shadai" if field == "deployment_id" and fresh else None)
        config[field] = prompts.line(prompts.text[field], default=default)
    if not fresh and existing is None:
        config["netskope_start_epoch"] = _epoch(prompts.line(prompts.text["netskope_start_epoch"]))
    if prompts.yes(prompts.text["advanced"]):
        for field in ("netskope_collector_id", "netskope_site_id", "zscaler_collector_id", "zscaler_feed_id"):
            config[field] = prompts.line(prompts.text[field], default=config[field])
        field = "netskope_start_epoch"
        config[field] = _epoch(prompts.line(prompts.text[field], default=str(config[field])))
        for field in control.EDGE_DEFAULTS:
            config[field] = prompts.line(prompts.text[field], default=config[field])
        for field in control.OPTION_DEFAULTS:
            config[field] = prompts.yes(prompts.text[field], default=config[field])
    config = control.validate_config(config)
    if len(control.json_bytes(config)) > MAX_CONFIGURATION_BYTES:
        raise control.KitError("invalid_configuration")
    return config


@contextlib.contextmanager
def _temporary_configuration(output, raw):
    if len(raw) > MAX_CONFIGURATION_BYTES:
        raise control.KitError("invalid_configuration")
    parent = _destination_parent(output)
    descriptor = None
    created = False
    identity = None
    directory_identity = None
    name = ".shadai-community-" + secrets.token_hex(16)
    previous_umask = os.umask(0o077)
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent)
        created = True
        descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        directory_identity = os.fstat(descriptor)
        control._directory(directory_identity, private=True)
        file_fd = os.open("public.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=descriptor)
        identity = os.fstat(file_fd)
        with os.fdopen(file_fd, "wb") as writer:
            writer.write(raw)
            writer.flush()
            os.fsync(writer.fileno())
        os.umask(previous_umask)
        yield output.parent / name / "public.json"
    finally:
        os.umask(previous_umask)
        try:
            if descriptor is not None and identity is not None:
                with os.scandir(descriptor) as entries:
                    count = 0
                    for count, entry in enumerate(entries, 1):
                        if count > 1 or entry.name != "public.json":
                            raise control.KitError("temporary_cleanup_required")
                    if count != 1:
                        raise control.KitError("temporary_cleanup_required")
                current = os.stat("public.json", dir_fd=descriptor, follow_symlinks=False)
                if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                        or (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino)):
                    raise control.KitError("temporary_cleanup_required")
                os.unlink("public.json", dir_fd=descriptor)
            if created:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if directory_identity is not None and (current.st_dev, current.st_ino) != (
                        directory_identity.st_dev, directory_identity.st_ino):
                    raise control.KitError("temporary_cleanup_required")
                os.rmdir(name, dir_fd=parent)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            os.close(parent)


def run_setup(source_tree, output, *, from_config=None, lang="en", source=None, destination=None):
    control.linux_only()
    source = sys.stdin if source is None else source
    destination = sys.stdout if destination is None else destination
    if not source.isatty():
        raise control.KitError("interactive_terminal_required")
    _preflight_dependencies()
    output, source_tree = _path(output), _path(source_tree)
    parent = _destination_parent(output)
    os.close(parent)
    existing = production._load_configuration(_path(from_config))[0] if from_config is not None else None
    _preflight_dependencies(existing)
    prompts = Prompts(source, destination, lang)
    config = collect_configuration(prompts, existing)
    prompts.say(prompts.text["review"])
    summary = {key: value for key, value in config.items() if key != "declared_applications"}
    summary["declared_application_count"] = len(config["declared_applications"])
    prompts.say(json.dumps(summary, sort_keys=True, indent=2))
    prompts.yes(prompts.text["confirm"], confirmation=True)
    with _temporary_configuration(output, control.json_bytes(config)) as temporary:
        manifest = production.prepare(source_tree, output, temporary)
    prompts.say(prompts.text["prepared"])
    prompts.say(prompts.text["next"])
    controller = shlex.quote(str(output / "control.py"))
    for action in ("check --stage core", "build --stage core", "core-start --legacy-writers-stopped"):
        prompts.say("python3 " + controller + " " + action)
    prompts.say(GUIDE_URL)
    return manifest


def main(argv=None, *, default_source_tree=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New private Linux kit directory")
    parser.add_argument("--source-tree", type=Path, default=default_source_tree or Path.cwd())
    parser.add_argument("--from-config", type=Path,
                        help="Existing public production JSON; preserve its installation UUID")
    parser.add_argument("--lang", choices=("en", "fr"), default="en")
    args = parser.parse_args(argv)
    try:
        run_setup(args.source_tree, args.output, from_config=args.from_config, lang=args.lang)
        return 0
    except KeyboardInterrupt:
        status = "cancelled"
    except control.KitError as exc:
        status = str(exc)
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        status = "preparation_failed"
    print(json.dumps({"status": status}))
    if status == "dependency_required":
        print(TEXT[args.lang]["dependency"])
        print("python3 -m venv .venv-community")
        print(
            ".venv-community/bin/python -m pip install --require-hashes --no-deps --only-binary=:all: "
            "-r requirements/community.lock"
        )
    elif status == "backend_dependencies_required":
        print(TEXT[args.lang]["backend"])
        print(GUIDE_URL)
    elif status != "output_exists" and os.path.lexists(args.output):
        print(TEXT[args.lang]["partial"])
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
