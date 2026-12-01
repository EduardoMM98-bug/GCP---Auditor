
from datetime import datetime, timedelta, timezone

import pytest

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.conexion import Base
from database.modelos import Sesion, Usuario
from api.dependencias import obtener_usuario_actual
from seguridad.contrasenas import generar_hash
from seguridad.tokens import crear_token_acceso


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(engine)

    SessionTest = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    session = SessionTest()

    yield session

    session.close()
    engine.dispose()


@pytest.fixture
def usuario(db):
    nuevo_usuario = Usuario(
        email="dependencias@example.com",
        password_hash=generar_hash("ContrasenaSegura123!"),
        role="user",
        is_active=True,
    )

    db.add(nuevo_usuario)
    db.commit()
    db.refresh(nuevo_usuario)

    return nuevo_usuario


def crear_sesion(db, usuario, session_id="sesion-prueba"):
    nueva_sesion = Sesion(
        id=session_id,
        user_id=usuario.id,
        refresh_token_hash=f"hash-{session_id}",
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )

    db.add(nueva_sesion)
    db.commit()

    return nueva_sesion


def crear_token(usuario, session_id="sesion-prueba", role=None):
    return crear_token_acceso(
        user_id=usuario.id,
        role=role or usuario.role,
        session_id=session_id,
    )


def test_aceptar_usuario_autenticado(db, usuario):
    crear_sesion(db, usuario)

    token = crear_token(usuario)

    resultado = obtener_usuario_actual(
        access_token=token,
        db=db,
    )

    assert resultado.id == usuario.id
    assert resultado.email == usuario.email


def test_rechazar_sesion_sin_cookie(db):
    with pytest.raises(HTTPException) as error:
        obtener_usuario_actual(
            access_token=None,
            db=db,
        )

    assert error.value.status_code == 401


def test_rechazar_token_invalido(db):
    with pytest.raises(HTTPException) as error:
        obtener_usuario_actual(
            access_token="token-invalido",
            db=db,
        )

    assert error.value.status_code == 401


def test_rechazar_usuario_desactivado(db, usuario):
    crear_sesion(db, usuario)

    usuario.is_active = False
    db.commit()

    token = crear_token(usuario)

    with pytest.raises(HTTPException) as error:
        obtener_usuario_actual(
            access_token=token,
            db=db,
        )

    assert error.value.status_code == 401


def test_obtener_rol_actual_desde_base_de_datos(db, usuario):
    crear_sesion(db, usuario)

    token = crear_token(usuario, role="admin")

    resultado = obtener_usuario_actual(
        access_token=token,
        db=db,
    )

    assert resultado.role == "user"


def test_rechazar_sesion_revocada(db, usuario):
    sesion = crear_sesion(db, usuario)

    sesion.revoked_at = datetime.now(timezone.utc)
    db.commit()

    token = crear_token(usuario)

    with pytest.raises(HTTPException) as error:
        obtener_usuario_actual(
            access_token=token,
            db=db,
        )

    assert error.value.status_code == 401


def test_rechazar_sesion_expirada(db, usuario):
    sesion = crear_sesion(db, usuario)

    sesion.expires_at = datetime.now(timezone.utc) - timedelta(days=1)
    db.commit()

    token = crear_token(usuario)

    with pytest.raises(HTTPException) as error:
        obtener_usuario_actual(
            access_token=token,
            db=db,
        )

    assert error.value.status_code == 401


def test_rechazar_token_con_sesion_inexistente(db, usuario):
    token = crear_token(usuario, session_id="sesion-no-existe")

    with pytest.raises(HTTPException) as error:
        obtener_usuario_actual(
            access_token=token,
            db=db,
        )

    assert error.value.status_code == 401
