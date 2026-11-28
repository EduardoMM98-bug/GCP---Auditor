
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.main import app
from api.dependencias import obtener_usuario_actual
from database.conexion import Base, obtener_sesion
from database.modelos import Usuario


@pytest.fixture
def cliente():
    # Base de datos temporal para las pruebas.
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(engine)

    SessionTest = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    db = SessionTest()

    # Crear un usuario real de prueba.
    usuario = Usuario(
        email="seguridad@example.com",
        password_hash="hash-de-prueba",
        role="user",
        is_active=True,
    )

    db.add(usuario)
    db.commit()
    db.refresh(usuario)

    # Sustituir las dependencias por las de prueba.
    def obtener_db_prueba():
        yield db

    def obtener_usuario_prueba():
        return usuario

    app.dependency_overrides.clear()
    app.dependency_overrides[obtener_sesion] = obtener_db_prueba
    app.dependency_overrides[obtener_usuario_actual] = (
        obtener_usuario_prueba
    )

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


REGLA_PRUEBA = [
    {
        "name": "regla-prueba-ssh",
        "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [
            {
                "IPProtocol": "tcp",
                "ports": ["22"],
            }
        ],
    }
]


def test_rechaza_analisis_sin_autenticacion(cliente):
    # Quitar únicamente la autenticación simulada.
    app.dependency_overrides.pop(obtener_usuario_actual)

    respuesta = cliente.post(
        "/firewall/analizar",
        json=REGLA_PRUEBA,
    )

    assert respuesta.status_code == 401


def test_rechaza_analisis_sin_csrf(cliente):
    respuesta = cliente.post(
        "/firewall/analizar",
        json=REGLA_PRUEBA,
    )

    assert respuesta.status_code == 403


def test_rechaza_analisis_con_csrf_incorrecto(cliente):
    cliente.cookies.set("csrf_token", "token-correcto")

    respuesta = cliente.post(
        "/firewall/analizar",
        json=REGLA_PRUEBA,
        headers={
            "X-CSRF-Token": "token-incorrecto",
        },
    )

    assert respuesta.status_code == 403


def test_permite_analisis_con_csrf_valido(cliente):
    cliente.cookies.set("csrf_token", "token-correcto")

    respuesta = cliente.post(
        "/firewall/analizar",
        json=REGLA_PRUEBA,
        headers={
            "X-CSRF-Token": "token-correcto",
        },
    )

    assert respuesta.status_code == 200

    datos = respuesta.json()

    assert datos["total_reglas_analizadas"] == 1
    assert datos["total_hallazgos"] == 1
    assert datos["id_auditoria"]
