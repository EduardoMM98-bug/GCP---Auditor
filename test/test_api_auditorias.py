
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.main import app
from api.dependencias import obtener_usuario_actual
from database.conexion import obtener_sesion
from database.modelos import Base, Usuario, Auditoria, HallazgoDB


@pytest.fixture
def entorno_pruebas():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    SessionTest = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    db = SessionTest()

    usuario1 = Usuario(
        email="usuario1@test.com",
        password_hash="hash_prueba",
        role="user",
        is_active=True,
    )

    usuario2 = Usuario(
        email="usuario2@test.com",
        password_hash="hash_prueba",
        role="user",
        is_active=True,
    )

    db.add_all([usuario1, usuario2])
    db.commit()
    db.refresh(usuario1)
    db.refresh(usuario2)

    auditoria1 = Auditoria(
        user_id=usuario1.id,
        total_rules=3,
        total_findings=1,
        critical_count=1,
        high_count=0,
        medium_count=0,
        low_count=0,
    )

    auditoria2 = Auditoria(
        user_id=usuario2.id,
        total_rules=5,
        total_findings=0,
        critical_count=0,
        high_count=0,
        medium_count=0,
        low_count=0,
    )

    db.add_all([auditoria1, auditoria2])
    db.commit()
    db.refresh(auditoria1)
    db.refresh(auditoria2)

    hallazgo = HallazgoDB(
        audit_id=auditoria1.id,
        recurso="firewall-test",
        severidad="critica",
        titulo="SSH expuesto",
        detalle="Puerto SSH abierto.",
        remediacion="Restringir el acceso.",
        explicacion="Acceso remoto expuesto.",
        impacto="Riesgo de acceso no autorizado.",
        pasos_solucion=["Restringir IP de origen."],
        ejemplo_configuracion=None,
        referencia="Documentación de prueba",
    )

    db.add(hallazgo)
    db.commit()

    usuario_actual = {"usuario": usuario1}

    def obtener_usuario_prueba():
        return usuario_actual["usuario"]

    def obtener_db_prueba():
        try:
            yield db
        finally:
            pass

    app.dependency_overrides[obtener_usuario_actual] = (
        obtener_usuario_prueba
    )
    app.dependency_overrides[obtener_sesion] = obtener_db_prueba

    client = TestClient(app)

    yield {
        "client": client,
        "db": db,
        "usuario1": usuario1,
        "usuario2": usuario2,
        "auditoria1": auditoria1,
        "auditoria2": auditoria2,
        "usuario_actual": usuario_actual,
    }

    app.dependency_overrides.clear()
    db.close()
    engine.dispose()


def test_listar_solo_auditorias_propias(entorno_pruebas):
    client = entorno_pruebas["client"]

    respuesta = client.get("/auditorias")

    assert respuesta.status_code == 200

    datos = respuesta.json()

    assert datos["total"] == 1
    assert len(datos["auditorias"]) == 1
    assert (
        datos["auditorias"][0]["id"]
        == entorno_pruebas["auditoria1"].id
    )


def test_obtener_detalle_auditoria_propia(entorno_pruebas):
    client = entorno_pruebas["client"]
    auditoria_id = entorno_pruebas["auditoria1"].id

    respuesta = client.get(f"/auditorias/{auditoria_id}")

    assert respuesta.status_code == 200

    datos = respuesta.json()

    assert datos["id"] == auditoria_id
    assert len(datos["hallazgos"]) == 1
    assert datos["hallazgos"][0]["titulo"] == "SSH expuesto"


def test_rechazar_auditoria_de_otro_usuario(entorno_pruebas):
    client = entorno_pruebas["client"]
    auditoria_id = entorno_pruebas["auditoria2"].id

    respuesta = client.get(f"/auditorias/{auditoria_id}")

    assert respuesta.status_code == 404


def test_rechazar_auditoria_inexistente(entorno_pruebas):
    client = entorno_pruebas["client"]

    respuesta = client.get("/auditorias/id-inexistente")

    assert respuesta.status_code == 404
