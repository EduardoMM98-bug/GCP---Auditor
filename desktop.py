

from __future__ import annotations

import ctypes
import logging
import os
import socket
import sqlite3
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Callable

import tkinter as tk
from tkinter import messagebox, ttk


# ============================================================
# RUTAS Y CONFIGURACION
# ============================================================

PROJECT_DIR = Path(__file__).resolve().parent

DIRECTORIO_DATOS = (
    Path.home() / "Documents" / "GCP-Auditor_Data"
).resolve()

RUTA_DB = DIRECTORIO_DATOS / "gcp_auditor.db"
RUTA_LOG = DIRECTORIO_DATOS / "gcp-auditor.log"

HOST = "127.0.0.1"
PORT = 8000
URL_LOCAL = f"http://{HOST}:{PORT}"

VERSION_ALEMBIC_ESPERADA = "d2cb5a888972"

TABLAS_ESPERADAS = {
    "users",
    "audits",
    "findings",
    "invitations",
    "sessions",
    "refresh_tokens",
}

logger = logging.getLogger("GCP-Auditor")


# ============================================================
# REGISTRO DE ERRORES
# ============================================================

def configurar_registro() -> None:
    DIRECTORIO_DATOS.mkdir(
        parents=True,
        exist_ok=True,
    )

    handler = logging.FileHandler(
        RUTA_LOG,
        encoding="utf-8",
    )

    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        )
    )

    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.propagate = False

    logger.info("=" * 50)
    logger.info("Inicio de GCP-Auditor Desktop")


def mostrar_error(titulo: str, mensaje: str) -> None:
    try:
        ctypes.windll.user32.MessageBoxW(
            None,
            mensaje,
            titulo,
            0x10,
        )
    except Exception:
        logger.exception(
            "No se pudo mostrar el mensaje gráfico."
        )


# ============================================================
# PREPARACION DEL ENTORNO
# ============================================================

def preparar_entorno() -> None:
    DIRECTORIO_DATOS.mkdir(
        parents=True,
        exist_ok=True,
    )

    if str(PROJECT_DIR) not in sys.path:
        sys.path.insert(0, str(PROJECT_DIR))

    os.environ["APP_ENV"] = "desktop"
    os.environ["GCP_AUDITOR_DESKTOP"] = "true"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["COOKIE_SAMESITE"] = "lax"

    os.environ["DATABASE_URL"] = (
        f"sqlite:///{RUTA_DB.as_posix()}"
    )

    from seguridad.configuracion_local import (
        configurar_jwt_escritorio,
    )

    configurar_jwt_escritorio(DIRECTORIO_DATOS)

    logger.info("Entorno de escritorio configurado.")
    logger.info(
        "Directorio de datos: %s",
        DIRECTORIO_DATOS,
    )


# ============================================================
# INSPECCION DE BASE DE DATOS
# ============================================================

def inspeccionar_base_existente() -> bool:

    if not RUTA_DB.exists():
        return False

    if not RUTA_DB.is_file():
        raise RuntimeError(
            "La ruta de la base de datos no es un archivo."
        )

    uri = RUTA_DB.resolve().as_uri() + "?mode=ro"
    conexion = None

    try:
        conexion = sqlite3.connect(
            uri,
            uri=True,
            timeout=5,
        )

        conexion.execute("PRAGMA query_only = ON")

        resultados = conexion.execute(
            "PRAGMA quick_check"
        ).fetchall()

        if resultados != [("ok",)]:
            raise RuntimeError(
                "La base de datos no superó la comprobación "
                "de integridad SQLite. No se modificará."
            )

        tablas = {
            fila[0]
            for fila in conexion.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
            """).fetchall()
        }

        if "alembic_version" not in tablas:
            raise RuntimeError(
                "La base existente no contiene alembic_version."
            )

        versiones = conexion.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchall()

        if versiones != [(VERSION_ALEMBIC_ESPERADA,)]:
            raise RuntimeError(
                "La versión de Alembic no coincide. "
                "La base no será modificada."
            )

        faltantes = TABLAS_ESPERADAS - tablas

        if faltantes:
            raise RuntimeError(
                "Faltan tablas requeridas: "
                + ", ".join(sorted(faltantes))
            )

    except sqlite3.Error as error:
        raise RuntimeError(
            "No se pudo verificar la base de datos existente."
        ) from error

    finally:
        if conexion is not None:
            conexion.close()

    logger.info("Base de datos existente verificada.")
    logger.info("Versión Alembic: %s", VERSION_ALEMBIC_ESPERADA)
    logger.info("Integridad SQLite correcta.")

    return True


# ============================================================
# INICIALIZACION DE INSTALACION NUEVA
# ============================================================

def inicializar_base_nueva() -> None:

    if RUTA_DB.exists():
        raise RuntimeError(
            "Se canceló la inicialización: "
            "el archivo de base de datos ya existe."
        )

    if "DATABASE_URL" not in os.environ:
        raise RuntimeError(
            "DATABASE_URL no está configurada."
        )

    archivo_alembic = PROJECT_DIR / "alembic.ini"

    if not archivo_alembic.is_file():
        raise RuntimeError(
            "No se encontró alembic.ini."
        )

    directorio_migraciones = (
        PROJECT_DIR / "database" / "migraciones"
    )

    if not directorio_migraciones.is_dir():
        raise RuntimeError(
            "No se encontró el directorio de migraciones."
        )

    logger.info("Inicializando base de datos nueva.")

    from alembic import command
    from alembic.config import Config

    configuracion = Config(str(archivo_alembic))

    ruta_migraciones = str(
        directorio_migraciones
    ).replace("\\", "/").replace("%", "%%")

    configuracion.set_main_option(
        "script_location",
        ruta_migraciones,
    )

    configuracion.set_main_option(
        "sqlalchemy.url",
        os.environ["DATABASE_URL"].replace("%", "%%"),
    )

    try:
        command.upgrade(configuracion, "head")

    finally:
        modulo_conexion = sys.modules.get(
            "database.conexion"
        )

        if modulo_conexion is not None:
            modulo_conexion.engine.dispose()

    if not RUTA_DB.exists():
        raise RuntimeError(
            "Alembic terminó, pero no creó la base esperada."
        )

    if not inspeccionar_base_existente():
        raise RuntimeError(
            "Falló la verificación posterior a las migraciones."
        )

    logger.info("Base de datos inicializada correctamente.")


# ============================================================
# ADMINISTRADOR INICIAL
# ============================================================

def verificar_administrador() -> None:

    from sqlalchemy import select

    from database.conexion import SessionLocal
    from database.modelos import Usuario

    with SessionLocal() as db:
        administrador = db.scalar(
            select(Usuario.id)
            .where(Usuario.role == "admin")
            .limit(1)
        )

    if administrador:
        logger.info("Administrador existente detectado.")
        return

    logger.info(
        "No existe administrador. Abriendo asistente gráfico."
    )

    from crear_admin import crear_admin_gui

    creado = crear_admin_gui()

    if not creado:
        raise RuntimeError(
            "La creación del administrador fue cancelada "
            "o no pudo completarse."
        )

    with SessionLocal() as db:
        administrador = db.scalar(
            select(Usuario.id)
            .where(Usuario.role == "admin")
            .limit(1)
        )

    if not administrador:
        raise RuntimeError(
            "No se pudo verificar la creación del administrador."
        )

    logger.info("Administrador inicial verificado.")


# ============================================================
# DISPONIBILIDAD DEL PUERTO
# ============================================================

def puerto_disponible() -> bool:

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as conexion:

        conexion.settimeout(1)
        resultado = conexion.connect_ex((HOST, PORT))

    return resultado != 0


# ============================================================
# ADMINISTRADOR DE GCP-AUDITOR
# ============================================================

class AdministradorGCPAuditor:

    def __init__(self, root: tk.Tk):

        self.root = root
        self.servidor = None
        self.hilo_servidor = None

        self.cerrando = False
        self.operacion_en_curso = False

        self.estado = tk.StringVar(
            value="Preparando aplicación..."
        )

        self._crear_interfaz()

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.solicitar_cierre,
        )

        self.root.after(500, self.iniciar_servidor)

    # --------------------------------------------------------
    # INTERFAZ
    # --------------------------------------------------------

    def _crear_interfaz(self) -> None:

        self.root.title("GCP-Auditor | Administrador")
        self.root.geometry("490x410")
        self.root.minsize(450, 390)
        self.root.resizable(False, False)

        contenedor = ttk.Frame(
            self.root,
            padding=24,
        )
        contenedor.pack(fill="both", expand=True)

        encabezado = ttk.Frame(contenedor)
        encabezado.pack(fill="x", pady=(0, 18))

        ttk.Label(
            encabezado,
            text="GCP-Auditor",
            font=("Segoe UI", 20, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            encabezado,
            text="Administrador de aplicación",
            font=("Segoe UI", 10),
        ).pack(anchor="w", pady=(3, 0))

        ttk.Separator(
            contenedor,
            orient="horizontal",
        ).pack(fill="x", pady=(0, 18))

        self.etiqueta_estado = ttk.Label(
            contenedor,
            textvariable=self.estado,
            font=("Segoe UI", 11, "bold"),
            wraplength=420,
        )
        self.etiqueta_estado.pack(
            anchor="w",
            pady=(0, 15),
        )

        ttk.Label(
            contenedor,
            text="Dirección local",
        ).pack(anchor="w")

        ttk.Label(
            contenedor,
            text=URL_LOCAL,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(3, 18))

        self.boton_abrir = ttk.Button(
            contenedor,
            text="Abrir Dashboard",
            command=self.abrir_dashboard,
        )
        self.boton_abrir.pack(fill="x", pady=5)

        self.boton_reiniciar = ttk.Button(
            contenedor,
            text="Reiniciar servicio",
            command=self.reiniciar_servidor,
        )
        self.boton_reiniciar.pack(fill="x", pady=5)

        self.boton_cerrar = ttk.Button(
            contenedor,
            text="Cerrar GCP-Auditor",
            command=self.solicitar_cierre,
        )
        self.boton_cerrar.pack(fill="x", pady=5)

        ttk.Separator(
            contenedor,
            orient="horizontal",
        ).pack(fill="x", pady=(18, 12))

        ttk.Label(
            contenedor,
            text="Los datos y auditorías se conservan al cerrar.",
            font=("Segoe UI", 9),
        ).pack(anchor="center")

        self._actualizar_botones()

    # --------------------------------------------------------
    # ESTADO DE LA INTERFAZ
    # --------------------------------------------------------

    def _actualizar_botones(self) -> None:

        ocupado = (
            self.operacion_en_curso
            or self.cerrando
        )

        self.boton_abrir.configure(
            state=(
                "normal"
                if self.servidor_activo() and not ocupado
                else "disabled"
            )
        )

        self.boton_reiniciar.configure(
            state=(
                "normal"
                if self.servidor_activo() and not ocupado
                else "disabled"
            )
        )

        self.boton_cerrar.configure(
            state=(
                "disabled"
                if self.cerrando
                else "normal"
            )
        )

    def servidor_activo(self) -> bool:
        return bool(
            self.servidor
            and self.servidor.started
            and self.hilo_servidor
            and self.hilo_servidor.is_alive()
        )

    # --------------------------------------------------------
    # INICIAR SERVIDOR
    # --------------------------------------------------------

    def iniciar_servidor(self) -> None:

        if self.cerrando:
            return

        if self.operacion_en_curso:
            return

        self.operacion_en_curso = True
        self.estado.set("Iniciando servidor local...")
        self._actualizar_botones()

        hilo = threading.Thread(
            target=self._iniciar_servidor_trabajo,
            name="GCP-Auditor-Start",
            daemon=True,
        )
        hilo.start()

    def _iniciar_servidor_trabajo(self) -> None:

        try:
            if not puerto_disponible():
                raise RuntimeError(
                    f"El puerto {PORT} ya está ocupado. "
                    "No se iniciará otra instancia."
                )

            import uvicorn

            from api.main import app

            configuracion = uvicorn.Config(
                app=app,
                host=HOST,
                port=PORT,
                log_level="warning",
                access_log=False,
                log_config=None,
            )

            servidor = uvicorn.Server(configuracion)

            hilo = threading.Thread(
                target=servidor.run,
                name="GCP-Auditor-API",
                daemon=True,
            )

            self.servidor = servidor
            self.hilo_servidor = hilo

            hilo.start()

            limite = time.monotonic() + 25

            while time.monotonic() < limite:

                if servidor.started:
                    logger.info("Servidor iniciado.")
                    logger.info("Dirección: %s", URL_LOCAL)

                    self.root.after(
                        0,
                        self._servidor_iniciado,
                    )
                    return

                if not hilo.is_alive():
                    raise RuntimeError(
                        "El servidor terminó antes de iniciar."
                    )

                time.sleep(0.2)

            servidor.should_exit = True
            hilo.join(timeout=10)

            raise RuntimeError(
                "Tiempo agotado esperando el inicio del servidor."
            )

        except Exception as error:

            logger.exception(
                "Error al iniciar el servidor."
            )

            self.root.after(
                0,
                lambda mensaje=str(error):
                self._error_inicio(mensaje),
            )

    def _servidor_iniciado(self) -> None:

        self.operacion_en_curso = False

        if self.cerrando:
            self._actualizar_botones()
            return

        self.estado.set(
            "GCP-Auditor está ejecutándose correctamente."
        )

        self._actualizar_botones()

        logger.info("Administrador de escritorio disponible.")

        try:
            webbrowser.open(URL_LOCAL)
        except Exception:
            logger.exception(
                "No se pudo abrir el navegador automáticamente."
            )

        self._vigilar_servidor()

    def _error_inicio(self, mensaje: str) -> None:

        self.operacion_en_curso = False

        self.estado.set("No se pudo iniciar el servidor.")

        self._actualizar_botones()

        logger.error("Inicio fallido: %s", mensaje)

        messagebox.showerror(
            "GCP-Auditor - Error",
            (
                "No se pudo iniciar GCP-Auditor.\n\n"
                f"Detalle: {mensaje}\n\n"
                "Consulta el registro en:\n"
                f"{RUTA_LOG}"
            ),
            parent=self.root,
        )

    # --------------------------------------------------------
    # VIGILANCIA DEL SERVIDOR
    # --------------------------------------------------------

    def _vigilar_servidor(self) -> None:

        if self.cerrando:
            return

        if not self.hilo_servidor:
            return

        if self.hilo_servidor.is_alive():
            self.root.after(
                1000,
                self._vigilar_servidor,
            )
            return

        if self.operacion_en_curso:
            return

        self.estado.set(
            "El servidor se ha detenido."
        )

        self._actualizar_botones()

        logger.warning(
            "El servidor terminó inesperadamente."
        )

    # --------------------------------------------------------
    # ABRIR DASHBOARD
    # --------------------------------------------------------

    def abrir_dashboard(self) -> None:

        if not self.servidor_activo():
            messagebox.showwarning(
                "GCP-Auditor",
                "El servidor no está disponible.",
                parent=self.root,
            )
            return

        try:
            webbrowser.open(URL_LOCAL)
            logger.info("Dashboard solicitado.")
        except Exception:
            logger.exception(
                "No se pudo abrir el navegador."
            )

            messagebox.showerror(
                "GCP-Auditor",
                "No se pudo abrir el navegador.",
                parent=self.root,
            )

    # --------------------------------------------------------
    # DETENER SERVIDOR
    # --------------------------------------------------------

    def _detener_servidor_trabajo(
        self,
        callback: Callable[[], None],
    ) -> None:

        servidor = self.servidor
        hilo = self.hilo_servidor

        try:
            if servidor is not None:
                servidor.should_exit = True

            if hilo is not None and hilo.is_alive():
                hilo.join(timeout=15)

            if hilo is not None and hilo.is_alive():
                raise RuntimeError(
                    "El servidor no respondió a la solicitud "
                    "de cierre dentro del tiempo esperado."
                )

            self.root.after(0, callback)

        except Exception as error:

            logger.exception(
                "Error al detener el servidor."
            )

            self.root.after(
                0,
                lambda mensaje=str(error):
                self._error_cierre(mensaje),
            )

    def _error_cierre(self, mensaje: str) -> None:

        self.operacion_en_curso = False
        self.cerrando = False

        self.estado.set(
            "No se pudo confirmar el cierre del servidor."
        )

        self._actualizar_botones()

        messagebox.showerror(
            "GCP-Auditor - Error de cierre",
            (
                f"{mensaje}\n\n"
                "No inicies otra instancia hasta verificar "
                "que el puerto esté libre."
            ),
            parent=self.root,
        )

    def _servidor_detenido(self) -> None:

        self.servidor = None
        self.hilo_servidor = None

        logger.info("Servidor detenido correctamente.")

        self.estado.set(
            "Servidor detenido."
        )

    # --------------------------------------------------------
    # REINICIAR SERVIDOR
    # --------------------------------------------------------

    def reiniciar_servidor(self) -> None:

        if self.cerrando or self.operacion_en_curso:
            return

        if not self.servidor_activo():
            messagebox.showwarning(
                "GCP-Auditor",
                "El servidor no está activo para reiniciarlo.",
                parent=self.root,
            )
            return

        confirmar = messagebox.askyesno(
            "Reiniciar GCP-Auditor",
            (
                "Se cerrará temporalmente el servidor "
                "y se iniciará nuevamente.\n\n"
                "¿Deseas continuar?"
            ),
            parent=self.root,
        )

        if not confirmar:
            return

        self.operacion_en_curso = True
        self.estado.set("Reiniciando servidor...")
        self._actualizar_botones()

        self._detener_servidor_trabajo(
            self._continuar_reinicio,
        )

    def _continuar_reinicio(self) -> None:

        self._servidor_detenido()

        self.operacion_en_curso = False

        if not self.cerrando:
            self.iniciar_servidor()

    # --------------------------------------------------------
    # CERRAR APLICACION
    # --------------------------------------------------------

    def solicitar_cierre(self) -> None:

        if self.cerrando:
            return

        confirmar = messagebox.askyesno(
            "Cerrar GCP-Auditor",
            (
                "¿Deseas cerrar GCP-Auditor completamente?\n\n"
                "El servidor local se detendrá y el puerto "
                f"{PORT} quedará liberado.\n\n"
                "Tus auditorías, usuarios y datos "
                "se conservarán."
            ),
            parent=self.root,
        )

        if not confirmar:
            return

        self.cerrando = True
        self.operacion_en_curso = True

        self.estado.set("Cerrando GCP-Auditor...")
        self._actualizar_botones()

        if not self.servidor_activo():
            self._finalizar_cierre()
            return

        self._detener_servidor_trabajo(
            self._finalizar_cierre,
        )

    def _finalizar_cierre(self) -> None:

        self._servidor_detenido()

        logger.info(
            "GCP-Auditor cerrado correctamente."
        )

        self.root.destroy()


# ============================================================
# PUNTO DE ENTRADA
# ============================================================

def main() -> int:

    try:
        configurar_registro()

        logger.info(
            "Iniciando GCP-Auditor Desktop."
        )

        preparar_entorno()

        if RUTA_DB.exists():
            inspeccionar_base_existente()
        else:
            inicializar_base_nueva()

        verificar_administrador()

        root = tk.Tk()

        AdministradorGCPAuditor(root)

        root.mainloop()

        return 0

    except Exception as error:

        try:
            logger.exception(
                "Error durante el inicio de GCP-Auditor."
            )
        except Exception:
            pass

        mostrar_error(
            "GCP-Auditor - Error de inicio",
            (
                "La aplicación no pudo iniciarse.\n\n"
                f"Detalle: {error}\n\n"
                "Consulta el registro de errores en:\n"
                f"{RUTA_LOG}"
            ),
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
