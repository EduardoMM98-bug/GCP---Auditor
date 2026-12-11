import os
import secrets
from pathlib import Path


def configurar_jwt_escritorio(
    directorio_datos: Path | None = None,
) -> str:
    """
    Configura una clave JWT persistente para la aplicación Desktop.

    Si JWT_SECRET_KEY ya existe y es válida, se conserva.
    De lo contrario, se genera y almacena una clave local.
    """

    clave_entorno = os.environ.get("JWT_SECRET_KEY")

    if clave_entorno:
        if len(clave_entorno) < 32:
            raise RuntimeError(
                "JWT_SECRET_KEY existente no es válida."
            )
        return clave_entorno

    if directorio_datos is None:
        directorio_datos = (
            Path.home()
            / "Documents"
            / "GCP-Auditor_Data"
        )

    directorio_datos = Path(directorio_datos)
    directorio_datos.mkdir(
        parents=True,
        exist_ok=True,
    )

    archivo_clave = directorio_datos / ".jwt_secret"

    def leer_clave() -> str:
        clave = archivo_clave.read_text(
            encoding="utf-8"
        ).strip()

        if len(clave) < 32:
            raise RuntimeError(
                "El archivo de configuración JWT "
                "existe, pero contiene una clave inválida."
            )

        return clave

    if archivo_clave.exists():
        clave = leer_clave()
    else:
        nueva_clave = secrets.token_urlsafe(48)

        try:
            descriptor = os.open(
                archivo_clave,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )

            with os.fdopen(
                descriptor,
                "w",
                encoding="utf-8",
            ) as archivo:
                archivo.write(nueva_clave)
                archivo.flush()
                os.fsync(archivo.fileno())

            clave = nueva_clave

        except FileExistsError:
            clave = leer_clave()

    os.environ["JWT_SECRET_KEY"] = clave

    return clave
