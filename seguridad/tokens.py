import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from dotenv import load_dotenv


# Cargar variables del archivo .env ubicado en la raíz del proyecto.
RUTA_ENV = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(RUTA_ENV)


# Configuración JWT.
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "15")
)


# Validar configuración al cargar el módulo.
if not JWT_SECRET_KEY or len(JWT_SECRET_KEY) < 32:
    raise RuntimeError(
        "JWT_SECRET_KEY no está configurada correctamente."
    )

if JWT_ALGORITHM != "HS256":
    raise RuntimeError("Algoritmo JWT no permitido.")

if JWT_ACCESS_TOKEN_EXPIRE_MINUTES <= 0:
    raise RuntimeError(
        "El tiempo de expiración debe ser positivo."
    )


def crear_token_acceso(
    user_id: str,
    role: str,
    session_id: str,
) -> str:
    """Genera un JWT de acceso vinculado a una sesión."""

    ahora = datetime.now(timezone.utc)

    payload = {
        "sub": user_id,
        "role": role,
        "sid": session_id,
        "type": "access",
        "iat": ahora,
        "exp": ahora + timedelta(
            minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES
        ),
    }

    return jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM,
    )


def _validar_claims_acceso(payload: dict) -> dict:
    """Valida los claims obligatorios de un token de acceso."""

    if payload.get("type") != "access":
        raise jwt.InvalidTokenError(
            "Tipo de token incorrecto."
        )

    if payload.get("role") not in ("admin", "user"):
        raise jwt.InvalidTokenError("Rol no válido.")

    for claim in ("sub", "sid"):
        valor = payload.get(claim)

        if not isinstance(valor, str) or not valor:
            raise jwt.InvalidTokenError(
                f"Claim {claim} no válido."
            )

    return payload


def verificar_token(token: str) -> dict:
    """
    Verifica firma, expiración, algoritmo y claims
    de un JWT de acceso.
    """

    payload = jwt.decode(
        token,
        JWT_SECRET_KEY,
        algorithms=[JWT_ALGORITHM],
        options={
            "require": [
                "sub",
                "role",
                "sid",
                "type",
                "iat",
                "exp",
            ]
        },
    )

    return _validar_claims_acceso(payload)


def verificar_token_para_logout(token: str) -> dict:
    """
    Verifica la firma y los claims de un JWT de acceso
    sin exigir que siga vigente.

    Esta función debe utilizarse exclusivamente para logout.
    No permite autenticar peticiones protegidas.
    """

    payload = jwt.decode(
        token,
        JWT_SECRET_KEY,
        algorithms=[JWT_ALGORITHM],
        options={
            "require": [
                "sub",
                "role",
                "sid",
                "type",
                "iat",
                "exp",
            ],
            "verify_exp": False,
        },
    )

    return _validar_claims_acceso(payload)