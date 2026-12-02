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
    REFRESH_TOKEN_EXPIRE_DAYS,
    autenticar_usuario,
    renovar_sesion,
)
from seguridad.tokens import (
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
    verificar_token,
    verificar_token_para_logout,
)


router = APIRouter(
    prefix="/auth",
    tags=["Autenticación"],
)


# ============================================================
# ESQUEMAS
# ============================================================

class CredencialesLogin(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


# ============================================================
# CONFIGURACIÓN DE COOKIES
# ============================================================

def configuracion_cookies():
    """
    Valida la configuración de seguridad de las cookies.
    """

    app_env = os.getenv(
        "APP_ENV",
        "development",
    ).strip().lower()

    if app_env not in ("development", "production"):
        raise RuntimeError(
            "APP_ENV debe ser development o production."
        )

    secure_raw = os.getenv(
        "COOKIE_SECURE",
        "false",
    ).strip().lower()

    if secure_raw not in ("true", "false"):
        raise RuntimeError(
            "COOKIE_SECURE debe ser true o false."
        )

    cookie_secure = secure_raw == "true"

    cookie_samesite = os.getenv(
        "COOKIE_SAMESITE",
        "lax",
    ).strip().lower()

    if cookie_samesite not in ("lax", "strict", "none"):
        raise RuntimeError(
            "COOKIE_SAMESITE no es válido."
        )

    if app_env == "production" and not cookie_secure:
        raise RuntimeError(
            "En producción COOKIE_SECURE debe ser true."
        )

    if cookie_samesite == "none" and not cookie_secure:
        raise RuntimeError(
            "SameSite=None requiere cookies Secure."
        )

    return cookie_secure, cookie_samesite


# ============================================================
# EMISIÓN DE COOKIE CSRF
# ============================================================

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


# ============================================================
# EMISIÓN DE COOKIES DE AUTENTICACIÓN
# ============================================================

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
        max_age=JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )

    response.set_cookie(
        key="refresh_token",
        value=resultado["refresh_token"],
        httponly=True,
        secure=cookie_secure,
        samesite=cookie_samesite,
        max_age=REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path="/auth",
    )


# ============================================================
# ELIMINACIÓN DE COOKIES
# ============================================================

def eliminar_cookies_autenticacion(response: Response):
    """
    Elimina las cookies utilizando las mismas rutas
    y atributos de seguridad con los que fueron creadas.
    """

    cookie_secure, cookie_samesite = configuracion_cookies()

    response.delete_cookie(
        key="access_token",
        path="/",
        secure=cookie_secure,
        httponly=True,
        samesite=cookie_samesite,
    )

    response.delete_cookie(
        key="refresh_token",
        path="/auth",
        secure=cookie_secure,
        httponly=True,
        samesite=cookie_samesite,
    )

    response.delete_cookie(
        key="csrf_token",
        path="/",
        secure=cookie_secure,
        httponly=True,
        samesite=cookie_samesite,
    )


# ============================================================
# LOGIN
# ============================================================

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

    # Validar antes de crear una sesión en la base de datos.
    configuracion_cookies()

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


# ============================================================
# RECUPERACIÓN DE SESIÓN
# ============================================================

@router.get("/me")
def obtener_usuario_sesion(
    response: Response,
    usuario: Usuario = Depends(obtener_usuario_actual),
):
    """Devuelve los datos del usuario autenticado."""

    csrf_token = emitir_cookie_csrf(response)

    return {
        "user": {
            "id": usuario.id,
            "email": usuario.email,
            "role": usuario.role,
        },
        "csrf_token": csrf_token,
    }


# ============================================================
# RENOVACIÓN DE SESIÓN
# ============================================================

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

    # Validar antes de consumir o rotar el refresh token.
    configuracion_cookies()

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


# ============================================================
# INICIALIZACIÓN CSRF
# ============================================================

@router.post("/csrf")
def inicializar_csrf(response: Response):
    """
    Inicializa el token CSRF sin requerir autenticación.
    """

    csrf_token = emitir_cookie_csrf(response)

    return {
        "csrf_token": csrf_token,
    }


# ============================================================
# LOGOUT Y REVOCACIÓN
# ============================================================

@router.post("/logout")
def cerrar_sesion(
    response: Response,
    access_token: str | None = Cookie(
        default=None,
        alias="access_token",
    ),
    _: None = Depends(verificar_csrf),
    db: Session = Depends(obtener_sesion),
):
    """
    Revoca la sesión actual y elimina las cookies.

    Permite cerrar sesión aunque el access token haya
    expirado o la sesión ya esté revocada.

    La revocación solamente se realiza cuando el JWT
    tiene firma válida y su usuario y sesión coinciden
    con un registro de la base de datos.
    """

    # Validar la configuración antes de modificar datos.
    configuracion_cookies()

    payload = None

    if access_token:
        try:
            payload = verificar_token_para_logout(
                access_token
            )

        except jwt.InvalidTokenError:
            # Un token inválido no puede revocar sesiones.
            payload = None

    if payload is not None:
        user_id = payload["sub"]
        session_id = payload["sid"]

        ahora = datetime.now(timezone.utc)

        try:
            # Revocar exclusivamente la sesión que coincide
            # con el usuario y el identificador del JWT.
            db.execute(
                update(Sesion)
                .where(
                    Sesion.id == session_id,
                    Sesion.user_id == user_id,
                    Sesion.revoked_at.is_(None),
                )
                .values(
                    revoked_at=ahora,
                )
            )

            # Revocar todos los refresh tokens pendientes
            # asociados a esa sesión.
            db.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.session_id == session_id,
                    RefreshToken.revoked_at.is_(None),
                )
                .values(
                    revoked_at=ahora,
                )
            )

            db.commit()

        except Exception:
            db.rollback()
            raise

    # Las cookies se eliminan incluso si:
    # - No existe access token.
    # - El access token es inválido.
    # - El access token expiró.
    # - La sesión ya estaba revocada.
    # - La sesión ya no existe en la base de datos.

    eliminar_cookies_autenticacion(response)

    return {
        "mensaje": "Sesión cerrada correctamente.",
    }