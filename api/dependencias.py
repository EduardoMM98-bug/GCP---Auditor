
import secrets
from datetime import datetime, timezone

import jwt
from fastapi import Cookie, Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from database.conexion import obtener_sesion
from database.modelos import Sesion, Usuario
from seguridad.tokens import verificar_token


def obtener_usuario_actual(
    access_token: str | None = Cookie(default=None),
    db: Session = Depends(obtener_sesion),
) -> Usuario:
    """
    Valida el JWT, la sesión registrada y el estado del usuario.
    Distingue entre tokens expirados e inválidos.
    """

    if not access_token:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "authentication_required",
                "message": "Autenticación requerida.",
            },
        )

    # 1. Validar el JWT.
    try:
        payload = verificar_token(access_token)

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "access_token_expired",
                "message": "El token de acceso ha expirado.",
            },
        )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "invalid_token",
                "message": "El token de acceso no es válido.",
            },
        )

    # 2. Obtener los identificadores del token.
    user_id = payload.get("sub")
    session_id = payload.get("sid")

    if not user_id or not session_id:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "invalid_token",
                "message": "Identificadores de sesión no válidos.",
            },
        )

    # 3. Comprobar que la sesión exista y pertenezca al usuario.
    sesion = db.scalar(
        select(Sesion).where(
            Sesion.id == session_id,
            Sesion.user_id == user_id,
        )
    )

    if sesion is None:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "session_not_found",
                "message": "La sesión no existe.",
            },
        )

    if sesion.revoked_at is not None:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "session_revoked",
                "message": "La sesión ha sido revocada.",
            },
        )

    # 4. Comprobar la expiración de la sesión.
    ahora = datetime.now(timezone.utc)
    expiracion = sesion.expires_at

    # SQLite puede devolver datetime sin zona horaria.
    if expiracion.tzinfo is None:
        expiracion = expiracion.replace(tzinfo=timezone.utc)

    if expiracion <= ahora:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "session_expired",
                "message": "La sesión ha expirado.",
            },
        )

    # 5. Comprobar que el usuario exista y esté activo.
    usuario = db.scalar(
        select(Usuario).where(
            Usuario.id == user_id
        )
    )

    if usuario is None or not usuario.is_active:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "user_unauthorized",
                "message": "El usuario no está autorizado.",
            },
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
            detail={
                "code": "csrf_required",
                "message": "Validación CSRF requerida.",
            },
        )

    if not secrets.compare_digest(
        csrf_cookie,
        csrf_header,
    ):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "csrf_invalid",
                "message": "Token CSRF inválido.",
            },
        )
