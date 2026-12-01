
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from seguridad.tokens import (
    JWT_ALGORITHM,
    JWT_SECRET_KEY,
    crear_token_acceso,
    verificar_token,
)


def test_token_valido():
    token = crear_token_acceso(
        "usuario-prueba",
        "admin",
        "sesion-prueba",
    )

    payload = verificar_token(token)

    assert payload["sub"] == "usuario-prueba"
    assert payload["role"] == "admin"
    assert payload["sid"] == "sesion-prueba"
    assert payload["type"] == "access"


def test_token_manipulado():
    token = crear_token_acceso(
        "usuario-prueba",
        "admin",
        "sesion-prueba",
    )

    token_manipulado = token[:-5] + "XXXXX"

    with pytest.raises(jwt.InvalidTokenError):
        verificar_token(token_manipulado)


def test_token_expirado():
    ahora = datetime.now(timezone.utc)

    payload = {
        "sub": "usuario-prueba",
        "role": "admin",
        "sid": "sesion-prueba",
        "type": "access",
        "iat": ahora - timedelta(minutes=20),
        "exp": ahora - timedelta(minutes=10),
    }

    token = jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM,
    )

    with pytest.raises(jwt.ExpiredSignatureError):
        verificar_token(token)
