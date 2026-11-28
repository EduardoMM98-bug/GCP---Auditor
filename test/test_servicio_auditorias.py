
import pytest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.conexion import Base
from database.modelos import Usuario, Auditoria, HallazgoDB
from seguridad.contrasenas import generar_hash
from servicios.auditorias import (
    guardar_auditoria,
    listar_auditorias_usuario,
)


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(engine)

    SessionTest = sessionmaker(
        bind=engine,
        expire_on_commit=False,
    )

    sesion = SessionTest()

    usuario = Usuario(
        email="persistencia@example.com",
        password_hash=generar_hash("ClaveTemporal123!"),
        role="user",
        is_active=True,
    )

    sesion.add(usuario)
    sesion.commit()
    sesion.refresh(usuario)

    yield sesion, usuario

    sesion.close()
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_guardar_auditoria_y_hallazgos(db):
    sesion, usuario = db

    hallazgos = [
        {
            "id": "FW-SSH-01",
            "recurso": "regla-ssh",
            "severidad": "alta",
            "titulo": "SSH expuesto a Internet",
            "detalle": "Puerto 22 abierto.",
            "remediacion": "Restringir IP.",
            "explicacion": "Permite acceso remoto.",
            "impacto": "Intentos de acceso no autorizado.",
            "pasos_solucion": ["Limitar origen"],
            "ejemplo_configuracion": "sourceRanges restringido",
            "referencia": "Documentación de Google Cloud",
        }
    ]

    auditoria = guardar_auditoria(
        db=sesion,
        usuario_id=usuario.id,
        total_reglas=3,
        hallazgos=hallazgos,
        source_filename="prueba.json",
    )

    assert auditoria.id is not None
    assert auditoria.user_id == usuario.id
    assert auditoria.total_rules == 3
    assert auditoria.total_findings == 1
    assert auditoria.high_count == 1

    registros = sesion.scalars(
        select(HallazgoDB).where(
            HallazgoDB.audit_id == auditoria.id
        )
    ).all()

    assert len(registros) == 1
    assert registros[0].titulo == "SSH expuesto a Internet"


def test_listar_auditorias_solo_del_usuario(db):
    sesion, usuario = db

    guardar_auditoria(
        db=sesion,
        usuario_id=usuario.id,
        total_reglas=2,
        hallazgos=[],
    )

    resultado = listar_auditorias_usuario(
        db=sesion,
        usuario_id=usuario.id,
    )

    assert len(resultado) == 1
    assert resultado[0].user_id == usuario.id
