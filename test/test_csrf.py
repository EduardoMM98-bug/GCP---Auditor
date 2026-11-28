
import pytest
from fastapi import HTTPException

from api.dependencias import verificar_csrf


def test_acepta_tokens_iguales():
    resultado = verificar_csrf(
        csrf_cookie="token-seguro-123",
        csrf_header="token-seguro-123",
    )

    assert resultado is None


def test_rechaza_encabezado_ausente():
    with pytest.raises(HTTPException) as error:
        verificar_csrf(
            csrf_cookie="token-seguro-123",
            csrf_header=None,
        )

    assert error.value.status_code == 403


def test_rechaza_token_incorrecto():
    with pytest.raises(HTTPException) as error:
        verificar_csrf(
            csrf_cookie="token-correcto",
            csrf_header="token-incorrecto",
        )

    assert error.value.status_code == 403


def test_rechaza_cookie_ausente():
    with pytest.raises(HTTPException) as error:
        verificar_csrf(
            csrf_cookie=None,
            csrf_header="token-seguro-123",
        )

    assert error.value.status_code == 403


def test_rechaza_ambos_tokens_ausentes():
    with pytest.raises(HTTPException) as error:
        verificar_csrf(
            csrf_cookie=None,
            csrf_header=None,
        )

    assert error.value.status_code == 403
