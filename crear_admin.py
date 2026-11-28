
from getpass import getpass

from sqlalchemy import select

from database.conexion import SessionLocal
from database.modelos import Usuario
from seguridad.contrasenas import generar_hash


def crear_admin():
    db = SessionLocal()

    try:
        # Comprobar si ya existe un administrador.
        admin_existente = db.scalar(
            select(Usuario).where(Usuario.role == "admin")
        )

        if admin_existente:
            print("Ya existe un administrador.")
            return

        print("=== CREAR ADMINISTRADOR INICIAL ===")

        email = input("Correo electrónico: ").strip().lower()

        if not email or "@" not in email:
            print("El correo electrónico no es válido.")
            return

        # No mostrar la contraseña mientras se escribe.
        contrasena = getpass("Nueva contraseña: ")
        confirmacion = getpass("Confirma la contraseña: ")

        if contrasena != confirmacion:
            print("Las contraseñas no coinciden.")
            return

        if len(contrasena) < 12:
            print("La contraseña debe tener al menos 12 caracteres.")
            return

        # Crear usuario con contraseña protegida mediante Argon2id.
        nuevo_admin = Usuario(
            email=email,
            password_hash=generar_hash(contrasena),
            role="admin",
            is_active=True,
        )

        db.add(nuevo_admin)
        db.commit()

        print("Administrador creado correctamente.")

    except Exception:
        db.rollback()
        print("No fue posible crear el administrador.")
        raise

    finally:
        db.close()


if __name__ == "__main__":
    crear_admin()
