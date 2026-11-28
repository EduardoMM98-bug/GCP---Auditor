
from fastapi import Cookie, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

import jwt
import secrets

from fastapi import Cookie, Depends, Header, HTTPException
from database.conexion import obtener_sesion
from database.modelos import Usuario
from seguridad.tokens import verificar_token


def obtener_usuario_actual(
    access_token: str | None = Cookie(default=None),
    db: Session = Depends(obtener_sesion),
) -> Usuario:
    """
    Valida el JWT y recupera el usuario actual desde SQLite.
    """

    if not access_token:
        raise HTTPException(
            status_code=401,
            detail="Autenticación requerida.",
        )

    try:
        payload = verificar_token(access_token)
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada.",
        )

    user_id = payload.get("sub")

    if not user_id:
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida.",
        )

    usuario = db.scalar(
        select(Usuario).where(Usuario.id == user_id)
    )

    if usuario is None or not usuario.is_active:
        raise HTTPException(
            status_code=401,
            detail="Usuario no autorizado.",
        )

    return usuario

def verificar_csrf(
    csrf_cookie: str | None = Cookie(
        default=None,
        alias="csrf_token",
    ),
    csrf_header: str | None = Header(
        default=None,
        alias="X-CSRF-Token",
    ),
) -> None:
    """
    Comprueba que el token CSRF de la cookie
    coincida con el enviado en el encabezado.
    """

    if not csrf_cookie or not csrf_header:
        raise HTTPException(
            status_code=403,
            detail="Validación CSRF requerida.",
        )

    if not secrets.compare_digest(
        csrf_cookie,
        csrf_header,
    ):
        raise HTTPException(
            status_code=403,
            detail="Token CSRF inválido.",
        )