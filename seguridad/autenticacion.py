
from sqlalchemy import select
from sqlalchemy.orm import Session

from database.modelos import Usuario
from seguridad.contrasenas import verificar_contrasena
from seguridad.tokens import crear_token_acceso


def autenticar_usuario(
    db: Session,
    email: str,
    contrasena: str,
) -> dict | None:
    """
    Verifica las credenciales y genera un token de acceso.

    Devuelve None si las credenciales no son válidas
    o si la cuenta está desactivada.
    """

    email_normalizado = email.strip().lower()

    usuario = db.scalar(
        select(Usuario).where(
            Usuario.email == email_normalizado
        )
    )

    # No revelar si el correo existe o no.
    if usuario is None:
        return None

    if not verificar_contrasena(
        contrasena,
        usuario.password_hash,
    ):
        return None

    if not usuario.is_active:
        return None

    token = crear_token_acceso(
        user_id=usuario.id,
        role=usuario.role,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": usuario.id,
            "email": usuario.email,
            "role": usuario.role,
        },
    }
