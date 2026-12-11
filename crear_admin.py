

import logging
import re
import tkinter as tk

from getpass import getpass
from tkinter import messagebox

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from database.conexion import SessionLocal
from database.modelos import Usuario
from seguridad.contrasenas import generar_hash


logger = logging.getLogger(__name__)

LONGITUD_MINIMA_PASSWORD = 12
LONGITUD_MAXIMA_PASSWORD = 128


def validar_email(email: str) -> bool:
    """Comprueba el formato básico de una dirección de correo."""

    patron = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    return bool(re.fullmatch(patron, email))


def crear_administrador(
    email: str,
    password: str,
) -> tuple[bool, str]:
    """
    Crea el primer administrador.

    No modifica usuarios existentes ni restablece contraseñas.
    """

    email = email.strip().lower()

    if not validar_email(email):
        return False, "Introduce una dirección de correo válida."

    if len(password) < LONGITUD_MINIMA_PASSWORD:
        return False, (
            f"La contraseña debe tener al menos "
            f"{LONGITUD_MINIMA_PASSWORD} caracteres."
        )

    if len(password) > LONGITUD_MAXIMA_PASSWORD:
        return False, (
            f"La contraseña no puede superar "
            f"{LONGITUD_MAXIMA_PASSWORD} caracteres."
        )

    db = None

    try:
        db = SessionLocal()

        # Evitar crear un segundo administrador.
        administrador = db.scalar(
            select(Usuario).where(
                Usuario.role == "admin"
            )
        )

        if administrador is not None:
            return False, (
                "Ya existe un administrador registrado. "
                "No se realizaron cambios."
            )

        # Evitar duplicar una dirección de correo.
        usuario_existente = db.scalar(
            select(Usuario).where(
                Usuario.email == email
            )
        )

        if usuario_existente is not None:
            return False, (
                "Ya existe una cuenta registrada con ese correo."
            )

        nuevo_administrador = Usuario(
            email=email,
            password_hash=generar_hash(password),
            role="admin",
            is_active=True,
        )

        db.add(nuevo_administrador)
        db.commit()

        logger.info(
            "Se creó correctamente el primer administrador."
        )

        return True, "Administrador creado correctamente."

    except IntegrityError:
        if db is not None:
            db.rollback()

        logger.warning(
            "No se pudo crear el administrador por un conflicto "
            "de integridad de datos."
        )

        return False, (
            "No se pudo crear la cuenta porque existe un "
            "registro que entra en conflicto."
        )

    except Exception:
        if db is not None:
            db.rollback()

        logger.exception(
            "Error interno durante la creación del administrador."
        )

        return False, (
            "No fue posible crear el administrador. "
            "Consulta el registro de la aplicación."
        )

    finally:
        if db is not None:
            db.close()


def crear_admin_gui() -> bool:
    """
    Muestra la ventana para crear el primer administrador.

    Devuelve True si ya existe un administrador o si se creó
    correctamente. Devuelve False si se cancela o falla.
    """

    root = tk.Tk()

    root.title("Configuración inicial - GCP-Auditor")
    root.geometry("440x370")
    root.resizable(False, False)

    resultado = {
        "correcto": False,
    }

    tk.Label(
        root,
        text="Configuración del administrador",
        font=("Segoe UI", 15, "bold"),
    ).pack(pady=(20, 10))

    tk.Label(
        root,
        text=(
            "Crea la cuenta que administrará "
            "esta instalación de GCP-Auditor."
        ),
        font=("Segoe UI", 9),
        wraplength=380,
        justify="center",
    ).pack(pady=(0, 15))

    tk.Label(
        root,
        text="Correo electrónico:",
        font=("Segoe UI", 10),
    ).pack(anchor="w", padx=35)

    entrada_email = tk.Entry(
        root,
        width=43,
        font=("Segoe UI", 10),
    )
    entrada_email.pack(pady=(4, 12))

    tk.Label(
        root,
        text="Contraseña:",
        font=("Segoe UI", 10),
    ).pack(anchor="w", padx=35)

    entrada_password = tk.Entry(
        root,
        width=43,
        show="*",
        font=("Segoe UI", 10),
    )
    entrada_password.pack(pady=(4, 12))

    tk.Label(
        root,
        text="Confirmar contraseña:",
        font=("Segoe UI", 10),
    ).pack(anchor="w", padx=35)

    entrada_confirmacion = tk.Entry(
        root,
        width=43,
        show="*",
        font=("Segoe UI", 10),
    )
    entrada_confirmacion.pack(pady=(4, 15))

    def guardar_administrador():
        email = entrada_email.get().strip().lower()
        password = entrada_password.get()
        confirmacion = entrada_confirmacion.get()

        if password != confirmacion:
            messagebox.showerror(
                "Validación",
                "Las contraseñas no coinciden.",
                parent=root,
            )
            return

        correcto, mensaje = crear_administrador(
            email=email,
            password=password,
        )

        if correcto:
            resultado["correcto"] = True

            messagebox.showinfo(
                "GCP-Auditor",
                mensaje,
                parent=root,
            )

            root.destroy()
            return

        messagebox.showerror(
            "GCP-Auditor",
            mensaje,
            parent=root,
        )

    def cancelar():
        if messagebox.askyesno(
            "Cancelar configuración",
            "¿Deseas cancelar la creación del administrador?",
            parent=root,
        ):
            root.destroy()

    tk.Button(
        root,
        text="Crear administrador",
        width=25,
        command=guardar_administrador,
    ).pack(pady=(0, 8))

    tk.Button(
        root,
        text="Cancelar",
        width=25,
        command=cancelar,
    ).pack()

    root.protocol(
        "WM_DELETE_WINDOW",
        cancelar,
    )

    entrada_email.focus_set()

    root.mainloop()

    return resultado["correcto"]


def crear_admin() -> bool:
    """
    Crea el primer administrador desde la consola.
    """

    print("\n=== GCP-Auditor | Administrador inicial ===\n")

    db = None

    try:
        db = SessionLocal()

        administrador = db.scalar(
            select(Usuario).where(
                Usuario.role == "admin"
            )
        )

        if administrador is not None:
            print("Ya existe un administrador registrado.")
            return True

        email = input("Correo electrónico: ").strip().lower()

        if not validar_email(email):
            print("Error: dirección de correo no válida.")
            return False

        password = getpass("Contraseña: ")
        confirmacion = getpass("Confirmar contraseña: ")

        if password != confirmacion:
            print("Error: las contraseñas no coinciden.")
            return False

        if not (
            LONGITUD_MINIMA_PASSWORD
            <= len(password)
            <= LONGITUD_MAXIMA_PASSWORD
        ):
            print(
                "Error: la contraseña debe tener entre "
                f"{LONGITUD_MINIMA_PASSWORD} y "
                f"{LONGITUD_MAXIMA_PASSWORD} caracteres."
            )
            return False

        email_existente = db.scalar(
            select(Usuario).where(
                Usuario.email == email
            )
        )

        if email_existente is not None:
            print("Error: ese correo ya está registrado.")
            return False

        nuevo_administrador = Usuario(
            email=email,
            password_hash=generar_hash(password),
            role="admin",
            is_active=True,
        )

        db.add(nuevo_administrador)
        db.commit()

        logger.info(
            "Se creó correctamente el primer administrador."
        )

        print("\nAdministrador creado correctamente.")

        return True

    except IntegrityError:
        if db is not None:
            db.rollback()

        logger.warning(
            "Conflicto de integridad al crear administrador."
        )

        print(
            "Error: no se pudo crear la cuenta por un "
            "conflicto con un registro existente."
        )

        return False

    except Exception:
        if db is not None:
            db.rollback()

        logger.exception(
            "Error interno durante la creación del administrador."
        )

        print(
            "Error interno. Consulta el registro de la aplicación."
        )

        return False

    finally:
        if db is not None:
            db.close()


if __name__ == "__main__":
    crear_admin()
