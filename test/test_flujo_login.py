
import pytest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.main import app
from api.rutas.autenticacion import configuracion_cookies
from database.conexion import Base, obtener_sesion
from database.modelos import Sesion, Usuario, RefreshToken
from seguridad.contrasenas import generar_hash
from seguridad.autenticacion import (
    generar_hash_refresh,
    REFRESH_TOKEN_EXPIRE_DAYS,
)
from seguridad.tokens import JWT_ACCESS_TOKEN_EXPIRE_MINUTES


# ============================================================
# UTILIDADES DE PRUEBA
# ============================================================

def reemplazar_cookie(test_client, nombre, valor, path="/"):
    """
    Elimina todas las cookies con el mismo nombre,
    independientemente de su dominio o ruta.

    Después establece una única cookie con el valor indicado.
    Evita duplicados dentro del CookieJar de HTTPX.
    """

    cookies_existentes = list(test_client.cookies.jar)

    for cookie in cookies_existentes:
        if cookie.name == nombre:
            test_client.cookies.jar.clear(
                cookie.domain,
                cookie.path,
                cookie.name,
            )

    test_client.cookies.set(
        nombre,
        valor,
        path=path,
    )


def obtener_csrf(test_client):
    """Inicializa CSRF y devuelve el token."""

    respuesta = test_client.post("/auth/csrf")

    assert respuesta.status_code == 200

    token = respuesta.json()["csrf_token"]

    assert token
    assert test_client.cookies.get("csrf_token") == token

    return token


def iniciar_sesion(test_client):
    """Inicializa CSRF y después inicia sesión."""

    csrf_token = obtener_csrf(test_client)

    return test_client.post(
        "/auth/login",
        json={
            "email": "integracion@example.com",
            "password": "ContrasenaSegura123!",
        },
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )


# ============================================================
# FIXTURE
# ============================================================

@pytest.fixture
def cliente(monkeypatch):
    """
    Crea una base de datos SQLite temporal en memoria
    y configura el entorno de desarrollo para las pruebas.
    """

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("COOKIE_SAMESITE", "lax")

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

    app.dependency_overrides[obtener_sesion] = obtener_sesion_test

    try:
        with TestClient(app) as test_client:
            yield test_client, SessionTest

    finally:
        app.dependency_overrides.pop(obtener_sesion, None)
        engine.dispose()


# ============================================================
# LOGIN
# ============================================================

def test_login_emite_cookies_y_permite_analizar(cliente):
    test_client, SessionTest = cliente

    respuesta_login = iniciar_sesion(test_client)

    assert respuesta_login.status_code == 200

    datos = respuesta_login.json()

    assert datos["user"]["email"] == "integracion@example.com"
    assert datos["user"]["role"] == "user"

    cookies = respuesta_login.headers.get_list("set-cookie")

    assert any(
        "access_token=" in cookie
        and "httponly" in cookie.lower()
        for cookie in cookies
    )

    assert any(
        "refresh_token=" in cookie
        and "httponly" in cookie.lower()
        for cookie in cookies
    )

    assert any(
        "csrf_token=" in cookie
        for cookie in cookies
    )

    csrf_token = datos["csrf_token"]

    assert csrf_token
    assert test_client.cookies.get("csrf_token") == csrf_token
    assert test_client.cookies.get("access_token")
    assert test_client.cookies.get("refresh_token")

    db = SessionTest()

    try:
        sesiones = db.scalars(select(Sesion)).all()

        assert len(sesiones) == 1
        assert sesiones[0].user_id
        assert sesiones[0].revoked_at is None
        assert sesiones[0].refresh_token_hash

    finally:
        db.close()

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

    respuesta_analisis = test_client.post(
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


def test_login_rechaza_sin_csrf(cliente):
    test_client, SessionTest = cliente

    respuesta = test_client.post(
        "/auth/login",
        json={
            "email": "integracion@example.com",
            "password": "ContrasenaSegura123!",
        },
    )

    assert respuesta.status_code == 403

    assert test_client.cookies.get("access_token") is None
    assert test_client.cookies.get("refresh_token") is None

    db = SessionTest()

    try:
        sesiones = db.scalars(select(Sesion)).all()
        assert len(sesiones) == 0

    finally:
        db.close()


def test_login_rechaza_contrasena_incorrecta(cliente):
    test_client, SessionTest = cliente

    csrf_token = obtener_csrf(test_client)

    respuesta = test_client.post(
        "/auth/login",
        json={
            "email": "integracion@example.com",
            "password": "ContrasenaIncorrecta123!",
        },
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta.status_code == 401

    assert respuesta.json()["detail"] == (
        "Correo o contraseña incorrectos."
    )

    assert test_client.cookies.get("access_token") is None
    assert test_client.cookies.get("refresh_token") is None

    # La cookie CSRF puede permanecer porque
    # se inicializó antes de intentar iniciar sesión.
    assert test_client.cookies.get("csrf_token") == csrf_token

    db = SessionTest()

    try:
        sesiones = db.scalars(select(Sesion)).all()
        assert len(sesiones) == 0

    finally:
        db.close()


# ============================================================
# RECUPERACIÓN DE SESIÓN Y CSRF
# ============================================================

def test_recuperar_sesion_renueva_token_csrf(cliente):
    test_client, _ = cliente

    respuesta_login = iniciar_sesion(test_client)

    assert respuesta_login.status_code == 200

    token_anterior = respuesta_login.json()["csrf_token"]

    respuesta_me = test_client.get("/auth/me")

    assert respuesta_me.status_code == 200

    datos = respuesta_me.json()

    assert datos["user"]["email"] == "integracion@example.com"
    assert datos["user"]["role"] == "user"

    token_nuevo = datos["csrf_token"]

    assert token_nuevo
    assert token_nuevo != token_anterior
    assert test_client.cookies.get("csrf_token") == token_nuevo

    respuesta_analisis = test_client.post(
        "/firewall/analizar",
        json=[
            {
                "name": "regla-prueba",
                "direction": "INGRESS",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [
                    {
                        "IPProtocol": "tcp",
                        "ports": ["22"],
                    }
                ],
            }
        ],
        headers={
            "X-CSRF-Token": token_nuevo,
        },
    )

    assert respuesta_analisis.status_code == 200


# ============================================================
# REFRESH TOKEN Y ROTACIÓN
# ============================================================

def test_refresh_renueva_y_rotacion_token(cliente):
    test_client, SessionTest = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    refresh_anterior = test_client.cookies.get("refresh_token")
    csrf_token = login.json()["csrf_token"]

    assert refresh_anterior

    db = SessionTest()

    try:
        sesion_inicial = db.scalars(select(Sesion)).first()

        assert sesion_inicial is not None

        hash_anterior = sesion_inicial.refresh_token_hash
        session_id = sesion_inicial.id

    finally:
        db.close()

    respuesta = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta.status_code == 200

    datos = respuesta.json()

    assert datos["mensaje"] == "Sesión renovada."
    assert datos["user"]["email"] == "integracion@example.com"

    refresh_nuevo = test_client.cookies.get("refresh_token")
    csrf_nuevo = datos["csrf_token"]

    assert refresh_nuevo
    assert refresh_nuevo != refresh_anterior
    assert csrf_nuevo

    db = SessionTest()

    try:
        sesion_actual = db.get(Sesion, session_id)

        assert sesion_actual is not None
        assert sesion_actual.refresh_token_hash != hash_anterior

        assert sesion_actual.refresh_token_hash == (
            generar_hash_refresh(refresh_nuevo)
        )

    finally:
        db.close()


def test_refresh_rechaza_token_anterior(cliente):
    test_client, _ = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    refresh_anterior = test_client.cookies.get("refresh_token")
    csrf_token = login.json()["csrf_token"]

    renovacion = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert renovacion.status_code == 200

    csrf_nuevo = renovacion.json()["csrf_token"]

    reemplazar_cookie(
        test_client,
        "refresh_token",
        refresh_anterior,
        path="/auth",
    )

    reemplazar_cookie(
        test_client,
        "csrf_token",
        csrf_nuevo,
        path="/",
    )

    respuesta = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_nuevo,
        },
    )

    assert respuesta.status_code == 401


def test_refresh_rechaza_sin_csrf(cliente):
    test_client, _ = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    respuesta = test_client.post("/auth/refresh")

    assert respuesta.status_code == 403


def test_refresh_rechaza_token_invalido(cliente):
    test_client, _ = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    csrf_token = login.json()["csrf_token"]

    reemplazar_cookie(
        test_client,
        "refresh_token",
        "token-falso-invalido",
        path="/auth",
    )

    respuesta = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta.status_code == 401


def test_refresh_revoca_sesion_expirada(cliente):
    test_client, SessionTest = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    refresh_token = test_client.cookies.get("refresh_token")
    csrf_token = login.json()["csrf_token"]

    hash_refresh = generar_hash_refresh(refresh_token)

    db = SessionTest()

    try:
        sesion = db.scalars(
            select(Sesion).where(
                Sesion.refresh_token_hash == hash_refresh
            )
        ).first()

        assert sesion is not None

        session_id = sesion.id

        # Simular una sesión expirada.
        sesion.expires_at = (
            datetime.now(timezone.utc)
            - timedelta(minutes=1)
        )

        db.commit()

    finally:
        db.close()

    respuesta = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta.status_code == 401

    db = SessionTest()

    try:
        sesion = db.get(Sesion, session_id)

        assert sesion is not None
        assert sesion.revoked_at is not None

        registro_refresh = db.scalars(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh
            )
        ).first()

        assert registro_refresh is not None
        assert registro_refresh.revoked_at is not None

    finally:
        db.close()


# ============================================================
# LOGOUT Y REVOCACIÓN
# ============================================================

def test_logout_revoca_sesion_y_elimina_cookies(cliente):
    test_client, SessionTest = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    csrf_token = login.json()["csrf_token"]
    access_token = test_client.cookies.get("access_token")

    assert access_token

    from seguridad.tokens import verificar_token

    payload = verificar_token(access_token)
    session_id = payload["sid"]

    respuesta = test_client.post(
        "/auth/logout",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta.status_code == 200

    assert respuesta.json()["mensaje"] == (
        "Sesión cerrada correctamente."
    )

    db = SessionTest()

    try:
        sesion = db.get(Sesion, session_id)

        assert sesion is not None
        assert sesion.revoked_at is not None

    finally:
        db.close()

    assert test_client.cookies.get("access_token") is None
    assert test_client.cookies.get("refresh_token") is None
    assert test_client.cookies.get("csrf_token") is None


def test_logout_rechaza_sin_csrf(cliente):
    test_client, SessionTest = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    access_token = test_client.cookies.get("access_token")

    from seguridad.tokens import verificar_token

    payload = verificar_token(access_token)
    session_id = payload["sid"]

    respuesta = test_client.post("/auth/logout")

    assert respuesta.status_code == 403

    db = SessionTest()

    try:
        sesion = db.get(Sesion, session_id)

        assert sesion is not None
        assert sesion.revoked_at is None

    finally:
        db.close()


def test_logout_revocado_impide_acceso_protegido(cliente):
    test_client, _ = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    access_token = login.cookies.get("access_token")
    csrf_token = login.json()["csrf_token"]

    respuesta_logout = test_client.post(
        "/auth/logout",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta_logout.status_code == 200

    # Simular que alguien conserva el JWT anterior.
    reemplazar_cookie(
        test_client,
        "access_token",
        access_token,
        path="/",
    )

    respuesta_me = test_client.get("/auth/me")

    assert respuesta_me.status_code == 401


# ============================================================
# HISTORIAL DE REFRESH TOKENS
# ============================================================

def test_refresh_registra_historial_y_token_usado(cliente):
    test_client, SessionTest = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    refresh_anterior = test_client.cookies.get("refresh_token")
    csrf_token = login.json()["csrf_token"]

    hash_anterior = generar_hash_refresh(refresh_anterior)

    respuesta = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta.status_code == 200

    refresh_nuevo = test_client.cookies.get("refresh_token")
    hash_nuevo = generar_hash_refresh(refresh_nuevo)

    db = SessionTest()

    try:
        token_anterior_db = db.scalars(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_anterior
            )
        ).first()

        token_nuevo_db = db.scalars(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_nuevo
            )
        ).first()

        assert token_anterior_db is not None
        assert token_anterior_db.used_at is not None

        assert token_nuevo_db is not None
        assert token_nuevo_db.used_at is None
        assert token_nuevo_db.revoked_at is None

    finally:
        db.close()


def test_reutilizacion_refresh_revoca_sesion(cliente):
    test_client, SessionTest = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    refresh_anterior = test_client.cookies.get("refresh_token")
    csrf_token = login.json()["csrf_token"]

    access_token_actual = test_client.cookies.get("access_token")

    from seguridad.tokens import verificar_token

    payload = verificar_token(access_token_actual)
    session_id = payload["sid"]

    # Primera rotación.
    rotacion = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert rotacion.status_code == 200

    csrf_nuevo = rotacion.json()["csrf_token"]

    refresh_actual = test_client.cookies.get("refresh_token")
    access_token_nuevo = test_client.cookies.get("access_token")

    assert refresh_actual != refresh_anterior

    # Simular que el token fue consumido hace 30 segundos.
    db = SessionTest()

    try:
        registro_anterior = db.scalars(
            select(RefreshToken).where(
                RefreshToken.token_hash
                == generar_hash_refresh(refresh_anterior)
            )
        ).first()

        assert registro_anterior is not None
        assert registro_anterior.used_at is not None

        registro_anterior.used_at = (
            datetime.now(timezone.utc)
            - timedelta(seconds=30)
        )

        db.commit()

    finally:
        db.close()

    # Reutilización fuera de la ventana de gracia.
    reemplazar_cookie(
        test_client,
        "refresh_token",
        refresh_anterior,
        path="/auth",
    )

    reemplazar_cookie(
        test_client,
        "csrf_token",
        csrf_nuevo,
        path="/",
    )

    reutilizacion = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_nuevo,
        },
    )

    assert reutilizacion.status_code == 401

    db = SessionTest()

    try:
        sesion = db.get(Sesion, session_id)

        assert sesion is not None
        assert sesion.revoked_at is not None

    finally:
        db.close()

    # Incluso el access token vigente debe quedar invalidado.
    reemplazar_cookie(
        test_client,
        "access_token",
        access_token_nuevo,
        path="/",
    )

    respuesta_me = test_client.get("/auth/me")

    assert respuesta_me.status_code == 401


def test_refresh_token_desconocido_no_revoca_sesion(cliente):
    test_client, SessionTest = cliente

    login = iniciar_sesion(test_client)

    assert login.status_code == 200

    csrf_token = login.json()["csrf_token"]
    access_token = test_client.cookies.get("access_token")

    from seguridad.tokens import verificar_token

    payload = verificar_token(access_token)
    session_id = payload["sid"]

    reemplazar_cookie(
        test_client,
        "refresh_token",
        "token-desconocido-123",
        path="/auth",
    )

    reemplazar_cookie(
        test_client,
        "csrf_token",
        csrf_token,
        path="/",
    )

    respuesta = test_client.post(
        "/auth/refresh",
        headers={
            "X-CSRF-Token": csrf_token,
        },
    )

    assert respuesta.status_code == 401

    db = SessionTest()

    try:
        sesion = db.get(Sesion, session_id)

        assert sesion is not None
        assert sesion.revoked_at is None

    finally:
        db.close()


# ============================================================
# INICIALIZACIÓN CSRF
# ============================================================

def test_inicializar_csrf_sin_autenticacion(cliente):
    test_client, _ = cliente

    respuesta = test_client.post("/auth/csrf")

    assert respuesta.status_code == 200

    datos = respuesta.json()

    assert "csrf_token" in datos
    assert datos["csrf_token"]

    cookie = respuesta.cookies.get("csrf_token")

    assert cookie == datos["csrf_token"]

    set_cookie = respuesta.headers.get(
        "set-cookie",
        "",
    ).lower()

    assert "httponly" in set_cookie


# ============================================================
# CONFIGURACIÓN DE SEGURIDAD
# ============================================================

def test_configuracion_cookies_desarrollo(cliente):
    resultado = configuracion_cookies()

    assert resultado == (False, "lax")


def test_configuracion_cookies_produccion_exige_secure(
    cliente,
    monkeypatch,
):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("COOKIE_SAMESITE", "lax")

    with pytest.raises(
        RuntimeError,
        match="En producción COOKIE_SECURE debe ser true",
    ):
        configuracion_cookies()


def test_login_usa_expiraciones_correctas_en_cookies(cliente):
    test_client, _ = cliente

    respuesta = iniciar_sesion(test_client)

    assert respuesta.status_code == 200

    cookies = respuesta.headers.get_list("set-cookie")

    access_max_age = JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60
    refresh_max_age = REFRESH_TOKEN_EXPIRE_DAYS * 86400

    assert any(
        "access_token=" in cookie
        and f"max-age={access_max_age}" in cookie.lower()
        for cookie in cookies
    )

    assert any(
        "refresh_token=" in cookie
        and f"max-age={refresh_max_age}" in cookie.lower()
        for cookie in cookies
    )
