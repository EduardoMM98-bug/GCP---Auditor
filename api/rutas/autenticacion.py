
import os
import secrets
from datetime import datetime, timezone

import jwt
from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    HTTPException,
    Response,
)
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from api.dependencias import (
    obtener_usuario_actual,
    verificar_csrf,
)
from database.conexion import obtener_sesion
from database.modelos import (
    RefreshToken,
    Sesion,
    Usuario,
)
from seguridad.autenticacion import (
    autenticar_usuario,
    renovar_sesion,
)
from seguridad.tokens import verificar_token


router = APIRouter(
    prefix="/auth",
    tags=["Autenticación"],
)


class CredencialesLogin(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


def configuracion_cookies():
    """Valida la configuración de seguridad de las cookies."""

    cookie_secure = (
        os.getenv("COOKIE_SECURE", "false").lower() == "true"
    )

    cookie_samesite = (
        os.getenv("COOKIE_SAMESITE", "lax").lower()
    )

    if cookie_samesite not in ("lax", "strict", "none"):
        raise RuntimeError("COOKIE_SAMESITE no es válido.")

    if cookie_samesite == "none" and not cookie_secure:
        raise RuntimeError(
            "SameSite=None requiere cookies Secure."
        )

    return cookie_secure, cookie_samesite


def emitir_cookie_csrf(response: Response) -> str:
    """Genera un token CSRF y establece su cookie."""

    cookie_secure, cookie_samesite = configuracion_cookies()

    csrf_token = secrets.token_urlsafe(32)

    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=True,
        secure=cookie_secure,
        samesite=cookie_samesite,
        max_age=900,
        path="/",
    )

    return csrf_token


def emitir_cookies_autenticacion(
    response: Response,
    resultado: dict,
):
    """Establece las cookies de acceso y renovación."""

    cookie_secure, cookie_samesite = configuracion_cookies()

    response.set_cookie(
        key="access_token",
        value=resultado["access_token"],
        httponly=True,
        secure=cookie_secure,
        samesite=cookie_samesite,
        max_age=900,
        path="/",
    )

    response.set_cookie(
        key="refresh_token",
        value=resultado["refresh_token"],
        httponly=True,
        secure=cookie_secure,
        samesite=cookie_samesite,
        max_age=604800,
        path="/auth",
    )


@router.post("/login")
def iniciar_sesion(
    credenciales: CredencialesLogin,
    response: Response,
    _: None = Depends(verificar_csrf),
    db: Session = Depends(obtener_sesion),
):
    """
    Autentica al usuario después de validar CSRF
    y establece las cookies de autenticación.
    """

    resultado = autenticar_usuario(
        db=db,
        email=credenciales.email,
        contrasena=credenciales.password,
    )

    if resultado is None:
        raise HTTPException(
            status_code=401,
            detail="Correo o contraseña incorrectos.",
        )

    csrf_token = emitir_cookie_csrf(response)

    emitir_cookies_autenticacion(
        response=response,
        resultado=resultado,
    )

    return {
        "mensaje": "Autenticación correcta.",
        "user": resultado["user"],
        "csrf_token": csrf_token,
    }


@router.get("/me")
def obtener_usuario_sesion(
    response: Response,
    usuario: Usuario = Depends(obtener_usuario_actual),
):
    """Devuelve el usuario autenticado y renueva el token CSRF."""

    csrf_token = emitir_cookie_csrf(response)

    return {
        "user": {
            "id": usuario.id,
            "email": usuario.email,
            "role": usuario.role,
        },
        "csrf_token": csrf_token,
    }


@router.post("/refresh")
def refrescar_sesion(
    response: Response,
    refresh_token: str | None = Cookie(
        default=None,
        alias="refresh_token",
    ),
    _: None = Depends(verificar_csrf),
    db: Session = Depends(obtener_sesion),
):
    """Renueva los tokens de una sesión activa."""

    if not refresh_token:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "refresh_token_missing",
                "message": "Refresh Token requerido.",
            },
        )

    resultado = renovar_sesion(
        db=db,
        refresh_token=refresh_token,
    )

    if resultado is None:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "refresh_session_invalid",
                "message": "La sesión no puede renovarse.",
            },
        )

    csrf_token = emitir_cookie_csrf(response)

    emitir_cookies_autenticacion(
        response=response,
        resultado=resultado,
    )

    return {
        "mensaje": "Sesión renovada.",
        "user": resultado["user"],
        "csrf_token": csrf_token,
    }


@router.post("/csrf")
def inicializar_csrf(response: Response):
    """
    Inicializa el token CSRF sin requerir autenticación.

    Este endpoint no autentica ni renueva sesiones.
    Solamente permite obtener el token necesario
    para realizar peticiones protegidas.
    """

    csrf_token = emitir_cookie_csrf(response)

    return {
        "csrf_token": csrf_token,
    }


@router.post("/logout")
def cerrar_sesion(
    response: Response,
    usuario: Usuario = Depends(obtener_usuario_actual),
    _: None = Depends(verificar_csrf),
    access_token: str | None = Cookie(
        default=None,
        alias="access_token",
    ),
    db: Session = Depends(obtener_sesion),
):
    """Revoca la sesión actual y elimina las cookies."""

    if not access_token:
        raise HTTPException(
            status_code=401,
            detail="Sesión no encontrada.",
        )

    try:
        payload = verificar_token(access_token)

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida.",
        )

    session_id = payload.get("sid")

    sesion = db.scalar(
        select(Sesion).where(
            Sesion.id == session_id,
            Sesion.user_id == usuario.id,
        )
    )

    if sesion is None:
        raise HTTPException(
            status_code=401,
            detail="Sesión no encontrada.",
        )

    if sesion.revoked_at is None:
        ahora = datetime.now(timezone.utc)

        sesion.revoked_at = ahora

        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.session_id == sesion.id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(
                revoked_at=ahora,
            )
        )

        try:
            db.commit()

        except Exception:
            db.rollback()
            raise

    response.delete_cookie(
        key="access_token",
        path="/",
    )

    response.delete_cookie(
        key="refresh_token",
        path="/auth",
    )

    response.delete_cookie(
        key="csrf_token",
        path="/",
    )

    return {
        "mensaje": "Sesión cerrada correctamente.",
    }
