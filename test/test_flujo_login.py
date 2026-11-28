
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.main import app
from database.conexion import Base, obtener_sesion
from database.modelos import Usuario
from seguridad.contrasenas import generar_hash


@pytest.fixture
def cliente(monkeypatch):
    # Configuración controlada para las pruebas locales.
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("COOKIE_SAMESITE", "lax")

    # Base de datos temporal en memoria.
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

    def obtener_sesion_test():
        db = SessionTest()
        try:
            yield db
        finally:
            db.close()

    # Crear usuario de prueba.
    db = SessionTest()

    usuario = Usuario(
        email="integracion@example.com",
        password_hash=generar_hash("ContrasenaSegura123!"),
        role="user",
        is_active=True,
    )

    db.add(usuario)
    db.commit()
    db.close()

    # Sustituir la conexión real por la temporal.
    app.dependency_overrides[obtener_sesion] = obtener_sesion_test

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_login_emite_cookies_y_permite_analizar(cliente):
    # 1. Iniciar sesión mediante el endpoint real.
    respuesta_login = cliente.post(
        "/auth/login",
        json={
            "email": "integracion@example.com",
            "password": "ContrasenaSegura123!",
        },
    )

    assert respuesta_login.status_code == 200

    datos = respuesta_login.json()

    assert datos["user"]["email"] == "integracion@example.com"
    assert datos["user"]["role"] == "user"

    # 2. Comprobar que ambas cookies fueron emitidas.
    cookies = respuesta_login.headers.get_list("set-cookie")

    assert any(
        "access_token=" in cookie
        and "httponly" in cookie.lower()
        for cookie in cookies
    )

    assert any(
        "csrf_token=" in cookie
        for cookie in cookies
    )

    # 3. Comprobar que el token CSRF del cuerpo
    # coincide con el de la cookie.
    csrf_token = datos["csrf_token"]

    assert csrf_token
    assert cliente.cookies.get("csrf_token") == csrf_token
    assert cliente.cookies.get("access_token")

    # 4. Enviar una solicitud autenticada al analizador.
    regla_prueba = [
        {
            "name": "regla-integracion-ssh",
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

    respuesta_analisis = cliente.post(
        "/firewall/analizar",
        json=regla_prueba,
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta_analisis.status_code == 200

    resultado = respuesta_analisis.json()

    assert resultado["total_reglas_analizadas"] == 1
    assert "total_hallazgos" in resultado
    assert "hallazgos" in resultado


def test_login_rechaza_contrasena_incorrecta(cliente):
    respuesta = cliente.post(
        "/auth/login",
        json={
            "email": "integracion@example.com",
            "password": "ContrasenaIncorrecta123!",
        },
    )

    assert respuesta.status_code == 401
    assert respuesta.json()["detail"] == (
        "Correo o contraseña incorrectos."
    )

    assert cliente.cookies.get("access_token") is None
    assert cliente.cookies.get("csrf_token") is None
