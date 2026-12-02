
import os
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker


# =====================================================
# CONFIGURACION DE ALMACENAMIENTO
# =====================================================

APP_DATA_DIR = (
    Path.home()
    / "Documents"
    / "GCP-Auditor_Data"
)

DATABASE_PATH = APP_DATA_DIR / "gcp_auditor.db"

# Si no existe DATABASE_URL, conservar SQLite actual.
DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    DATABASE_URL = f"sqlite:///{DATABASE_PATH.as_posix()}"

# Identificar el motor seleccionado.
database_config = make_url(DATABASE_URL)
ES_SQLITE = database_config.get_backend_name() == "sqlite"


# Crear el directorio de SQLite si es necesario.
if ES_SQLITE and database_config.database:
    if database_config.database != ":memory:":
        ruta_db = Path(database_config.database).expanduser()
        ruta_db.parent.mkdir(parents=True, exist_ok=True)


# =====================================================
# BASE DE MODELOS
# =====================================================

class Base(DeclarativeBase):
    pass


# =====================================================
# MOTOR DE BASE DE DATOS
# =====================================================

engine_options = {
    "echo": False,
    "pool_pre_ping": True,
}

if ES_SQLITE:
    engine_options["connect_args"] = {
        "check_same_thread": False,
        "timeout": 30,
    }

engine = create_engine(
    DATABASE_URL,
    **engine_options,
)


# =====================================================
# CLAVES FORANEAS SQLITE
# =====================================================

if ES_SQLITE:

    @event.listens_for(engine, "connect")
    def activar_claves_foraneas(
        dbapi_connection,
        connection_record,
    ):
        cursor = dbapi_connection.cursor()

        try:
            cursor.execute("PRAGMA foreign_keys = ON")
        finally:
            cursor.close()


# =====================================================
# SESIONES
# =====================================================

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


def obtener_sesion():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()
