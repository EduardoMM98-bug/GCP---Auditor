
import pytest
import jwt

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.conexion import Base
from database.modelos import Usuario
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


def test_aceptar_usuario_autenticado(db, usuario):
    token = crear_token_acceso(usuario.id, usuario.role)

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
    usuario.is_active = False
    db.commit()

    token = crear_token_acceso(usuario.id, usuario.role)

    with pytest.raises(HTTPException) as error:
        obtener_usuario_actual(
            access_token=token,
            db=db,
        )

    assert error.value.status_code == 401


def test_obtener_rol_actual_desde_base_de_datos(db, usuario):
    token = crear_token_acceso(usuario.id, "admin")

    resultado = obtener_usuario_actual(
        access_token=token,
        db=db,
    )

    assert resultado.role == "user"
