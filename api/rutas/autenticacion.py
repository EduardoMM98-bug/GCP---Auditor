
import os
import secrets

from api.dependencias import obtener_usuario_actual
from database.modelos import Usuario
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database.conexion import obtener_sesion
from seguridad.autenticacion import autenticar_usuario


router = APIRouter(prefix="/auth", tags=["Autenticación"])


class CredencialesLogin(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


@router.post("/login")
def iniciar_sesion(
    credenciales: CredencialesLogin,
    response: Response,
    db: Session = Depends(obtener_sesion),
):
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

    # Configuración de cookies.
    cookie_secure = (
        os.getenv("COOKIE_SECURE", "false").lower() == "true"
    )
    cookie_samesite = os.getenv("COOKIE_SAMESITE", "lax").lower()

    if cookie_samesite not in ("lax", "strict", "none"):
        raise RuntimeError("COOKIE_SAMESITE no es válido.")

    if cookie_samesite == "none" and not cookie_secure:
        raise RuntimeError(
            "SameSite=None requiere cookies Secure."
        )

    # Protección CSRF: el frontend enviará este valor
    # en el encabezado X-CSRF-Token.
    csrf_token = secrets.token_urlsafe(32)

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
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        secure=cookie_secure,
        samesite=cookie_samesite,
        max_age=900,
        path="/",
    )

    return {
        "mensaje": "Autenticación correcta.",
        "user": resultado["user"],
        "csrf_token": csrf_token,
    }

@router.get("/me")
def obtener_usuario_sesion(
    usuario: Usuario = Depends(obtener_usuario_actual),
):
   """
   Devuelve los datos del usuario autenticado.
   No ezxpone informacion sensible.
   """
   return {
    "user": {
        "id": usuario.id,
        "email": usuario.email,
        "role": usuario.role,
    }
   }