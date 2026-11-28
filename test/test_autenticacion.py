
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.conexion import Base
from database.modelos import Usuario
from seguridad.autenticacion import autenticar_usuario
from seguridad.contrasenas import generar_hash
from seguridad.tokens import verificar_token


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
def usuario_activo(db):
    usuario = Usuario(
        email="prueba@example.com",
        password_hash=generar_hash("ContrasenaSegura123!"),
        role="user",
        is_active=True,
    )

    db.add(usuario)
    db.commit()
    db.refresh(usuario)

    return usuario


def test_login_correcto(db, usuario_activo):
    resultado = autenticar_usuario(
        db,
        "prueba@example.com",
        "ContrasenaSegura123!",
    )

    assert resultado is not None
    assert resultado["user"]["email"] == "prueba@example.com"
    assert resultado["user"]["role"] == "user"

    payload = verificar_token(resultado["access_token"])
    assert payload["sub"] == usuario_activo.id


def test_login_con_contrasena_incorrecta(db, usuario_activo):
    resultado = autenticar_usuario(
        db,
        "prueba@example.com",
        "ContrasenaIncorrecta123!",
    )

    assert resultado is None


def test_login_con_correo_inexistente(db):
    resultado = autenticar_usuario(
        db,
        "inexistente@example.com",
        "ContrasenaSegura123!",
    )

    assert resultado is None


def test_login_usuario_desactivado(db):
    usuario = Usuario(
        email="inactivo@example.com",
        password_hash=generar_hash("ContrasenaSegura123!"),
        role="user",
        is_active=False,
    )

    db.add(usuario)
    db.commit()

    resultado = autenticar_usuario(
        db,
        "inactivo@example.com",
        "ContrasenaSegura123!",
    )

    assert resultado is None
