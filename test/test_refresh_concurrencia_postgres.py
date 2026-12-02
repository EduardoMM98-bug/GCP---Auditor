
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from database.modelos import (
    Usuario,
    Sesion,
    RefreshToken,
    generar_uuid,
)

from seguridad.autenticacion import (
    generar_hash_refresh,
    renovar_sesion,
)


# ============================================================
# CONFIGURACIÓN DE LA PRUEBA
# ============================================================

DATABASE_URL = os.getenv("GCP_AUDITOR_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(
    not DATABASE_URL,
    reason="Se requiere GCP_AUDITOR_TEST_DATABASE_URL",
)


def validar_base_de_datos_pruebas(url):
    """
    Impide ejecutar esta prueba contra una base de datos
    distinta de la PostgreSQL local destinada a pruebas.
    """

    if not url:
        pytest.fail(
            "GCP_AUDITOR_TEST_DATABASE_URL no está configurada."
        )

    configuracion = make_url(url)

    if configuracion.get_backend_name() != "postgresql":
        pytest.fail(
            "La prueba requiere una base de datos PostgreSQL."
        )

    if configuracion.database != "gcp_auditor_test":
        pytest.fail(
            "Por seguridad, esta prueba solo permite "
            "la base de datos gcp_auditor_test."
        )

    if configuracion.username != "gcp_auditor_test_user":
        pytest.fail(
            "Usuario PostgreSQL no autorizado para esta prueba."
        )

    if configuracion.host not in ("localhost", "127.0.0.1"):
        pytest.fail(
            "Por seguridad, PostgreSQL debe estar en localhost."
        )

    if configuracion.port not in (None, 5432):
        pytest.fail(
            "Puerto PostgreSQL no autorizado para esta prueba."
        )


# ============================================================
# PRUEBA DE CONCURRENCIA POSTGRESQL
# ============================================================

def test_dos_renovaciones_simultaneas_postgresql():
    """
    Prueba de concurrencia real en PostgreSQL.

    Dos solicitudes intentan renovar el mismo refresh token.

    Condiciones esperadas:

    - Solo una renovación debe tener éxito.
    - La sesión debe permanecer activa.
    - El token original debe quedar consumido.
    - Debe existir un único refresh token vigente.
    - No deben producirse excepciones durante la renovación.
    """

    # ========================================================
    # 1. VALIDAR LA BASE DE DATOS
    # ========================================================

    validar_base_de_datos_pruebas(DATABASE_URL)

    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=0,
    )

    conexion_verificada = False
    SessionTest = None

    usuario_id = None
    session_id = None

    # ========================================================
    # 2. COMPROBAR LA CONEXIÓN
    # ========================================================

    try:
        with engine.connect() as conexion:
            conexion.execute(text("SELECT 1"))

        conexion_verificada = True

        assert engine.dialect.name == "postgresql"

        SessionTest = sessionmaker(
            bind=engine,
            autoflush=False,
            expire_on_commit=False,
        )

        # ====================================================
        # 3. GENERAR IDENTIFICADORES EXCLUSIVOS
        # ====================================================

        usuario_id = generar_uuid()
        session_id = generar_uuid()

        refresh_original = f"refresh-postgresql-{session_id}"
        hash_original = generar_hash_refresh(refresh_original)

        ahora = datetime.now(timezone.utc)

        # ====================================================
        # 4. CREAR LOS REGISTROS DE PRUEBA
        # ====================================================

        db = SessionTest()

        try:
            usuario = Usuario(
                id=usuario_id,
                email=f"concurrencia-{usuario_id}@example.com",
                password_hash="hash-no-utilizado-en-esta-prueba",
                role="user",
                is_active=True,
            )

            sesion = Sesion(
                id=session_id,
                user_id=usuario_id,
                refresh_token_hash=hash_original,
                expires_at=ahora + timedelta(days=7),
            )

            registro_refresh = RefreshToken(
                session_id=session_id,
                token_hash=hash_original,
            )

            # Primero insertar el usuario.
            db.add(usuario)
            db.flush()

            # Después insertar la sesión.
            db.add(sesion)
            db.flush()

            # Finalmente insertar el refresh token.
            db.add(registro_refresh)
            db.commit()

            print(
                "\nRegistros exclusivos de prueba creados."
            )

        except Exception:
            db.rollback()
            raise

        finally:
            db.close()

        # ====================================================
        # 5. EJECUTAR DOS RENOVACIONES SIMULTÁNEAS
        # ====================================================

        barrera = threading.Barrier(2)

        def renovar():
            db_thread = SessionTest()

            try:
                # Sincronizar ambos hilos para iniciar
                # las renovaciones prácticamente al mismo tiempo.
                barrera.wait(timeout=10)

                resultado = renovar_sesion(
                    db_thread,
                    refresh_original,
                )

                return {
                    "renovacion_exitosa": resultado is not None,
                    "error": None,
                }

            except Exception as exc:
                db_thread.rollback()

                # No imprimir resultados ni parámetros
                # que pudieran contener información sensible.
                return {
                    "renovacion_exitosa": False,
                    "error": type(exc).__name__,
                }

            finally:
                db_thread.close()

        with ThreadPoolExecutor(max_workers=2) as executor:
            futuros = [
                executor.submit(renovar),
                executor.submit(renovar),
            ]

            resultados = [
                futuro.result(timeout=40)
                for futuro in futuros
            ]

        exitos = sum(
            resultado["renovacion_exitosa"]
            for resultado in resultados
        )

        errores = [
            resultado["error"]
            for resultado in resultados
            if resultado["error"] is not None
        ]

        # ====================================================
        # 6. COMPROBAR EL ESTADO FINAL
        # ====================================================

        db = SessionTest()

        try:
            sesion_final = db.get(Sesion, session_id)

            historial = db.scalars(
                select(RefreshToken).where(
                    RefreshToken.session_id == session_id
                )
            ).all()

            assert sesion_final is not None

            tokens_usados = [
                token
                for token in historial
                if token.used_at is not None
            ]

            tokens_activos = [
                token
                for token in historial
                if token.used_at is None
                and token.revoked_at is None
            ]

            token_actual = [
                token
                for token in tokens_activos
                if token.token_hash == sesion_final.refresh_token_hash
            ]

            token_original_db = db.scalars(
                select(RefreshToken).where(
                    RefreshToken.token_hash == hash_original
                )
            ).first()

            print("\n===== POSTGRESQL: CONCURRENCIA =====")

            # Solo se imprimen resultados booleanos y errores.
            print(
                "Resultados:",
                [
                    {
                        "renovacion_exitosa": resultado[
                            "renovacion_exitosa"
                        ],
                        "error": resultado["error"],
                    }
                    for resultado in resultados
                ],
            )

            print("Renovaciones exitosas:", exitos)
            print("Errores:", errores)
            print("Tokens históricos:", len(historial))
            print("Tokens usados:", len(tokens_usados))
            print("Tokens activos:", len(tokens_activos))

            print(
                "Sesión revocada:",
                sesion_final.revoked_at is not None,
            )

            # No deben existir excepciones.
            assert errores == []

            # Solo una solicitud debe ganar.
            assert exitos == 1

            # La sesión debe permanecer activa.
            assert sesion_final.revoked_at is None

            # Debe existir el token original y el nuevo.
            assert len(historial) == 2

            # El token original debe estar consumido.
            assert len(tokens_usados) == 1
            assert token_original_db is not None
            assert token_original_db.used_at is not None

            # Solo debe existir un token vigente.
            assert len(tokens_activos) == 1
            assert len(token_actual) == 1

            # El token vigente debe ser diferente del original.
            assert sesion_final.refresh_token_hash != hash_original

        finally:
            db.close()

    finally:
        # ====================================================
        # 7. LIMPIEZA SEGURA
        # ====================================================

        try:
            # Limpiar exclusivamente si:
            # - PostgreSQL respondió correctamente.
            # - El motor de sesiones fue creado.
            # - Los identificadores de prueba existen.

            if (
                conexion_verificada
                and SessionTest is not None
                and usuario_id is not None
                and session_id is not None
            ):
                db = SessionTest()

                try:
                    # Eliminar primero los refresh tokens.
                    db.execute(
                        delete(RefreshToken).where(
                            RefreshToken.session_id == session_id
                        )
                    )

                    # Después eliminar la sesión.
                    db.execute(
                        delete(Sesion).where(
                            Sesion.id == session_id
                        )
                    )

                    # Finalmente eliminar el usuario.
                    db.execute(
                        delete(Usuario).where(
                            Usuario.id == usuario_id
                        )
                    )

                    db.commit()

                    print(
                        "\nDatos exclusivos de prueba eliminados."
                    )

                except Exception:
                    db.rollback()
                    raise

                finally:
                    db.close()

        finally:
            engine.dispose()
