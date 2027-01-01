"""Regroupement initial par chemin d'exécutable exact, sans accès au disque."""

from pathlib import PurePosixPath

from harnet.core.models import UNKNOWN_APPLICATION, Application, ProcessInstance


def application_for_process(process: ProcessInstance) -> Application:
    path = process.executable_path
    if not path or not path.startswith("/") or not PurePosixPath(path).name:
        return UNKNOWN_APPLICATION
    return Application(
        id=f"exe:{path}",
        display_name=PurePosixPath(path).name,
        executable_path=path,
    )
