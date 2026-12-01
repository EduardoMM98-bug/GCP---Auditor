
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from database.conexion import Base
from database.modelos import Usuario, Sesion, RefreshToken, generar_uuid
from seguridad.autenticacion import (
    generar_hash_refresh,
    renovar_sesion,
)


def test_dos_renovaciones_simultaneas(tmp_path):
    """
    Prueba aislada de concurrencia.

    Dos solicitudes intentan renovar el mismo refresh token.
    Debe existir un solo ganador y la sesión no debe revocarse
    por una carrera concurrente legítima.
    """

    db_path = tmp_path / "concurrencia.db"

    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={
            "check_same_thread": False,
            "timeout": 30,
        },
    )

    Base.metadata.create_all(engine)

    SessionTest = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    usuario_id = generar_uuid()
    session_id = generar_uuid()

    refresh_original = "refresh-token-concurrente-de-prueba"
    hash_original = generar_hash_refresh(refresh_original)

    ahora = datetime.now(timezone.utc)

    # Crear usuario, sesión y refresh token inicial.
    db = SessionTest()

    try:
        usuario = Usuario(
            id=usuario_id,
            email="concurrencia@example.com",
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

        db.add_all([
            usuario,
            sesion,
            registro_refresh,
        ])

        db.commit()

    finally:
        db.close()

    barrera = threading.Barrier(2)

    def renovar():
        db_thread = SessionTest()

        try:
            barrera.wait(timeout=10)

            resultado = renovar_sesion(
                db_thread,
                refresh_original,
            )

            return {
                "resultado": resultado,
                "error": None,
            }

        except Exception as exc:
            db_thread.rollback()

            return {
                "resultado": None,
                "error": repr(exc),
            }

        finally:
            db_thread.close()

    # Dos trabajadores y sesiones independientes.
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
        resultado["resultado"] is not None
        for resultado in resultados
    )

    errores = [
        resultado["error"]
        for resultado in resultados
        if resultado["error"] is not None
    ]

    # Revisar el estado final de la base aislada.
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
            if token.token_hash
            == sesion_final.refresh_token_hash
        ]

        print("\n===== RESULTADO CONCURRENCIA =====")
        print("Resultados:", resultados)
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

        # Exactamente una solicitud debe ganar.
        assert exitos == 1

        # La sesión legítima no debe ser revocada.
        assert sesion_final.revoked_at is None

        #Verifica el historial de rotacion.
        assert len(historial) == 2
        assert len(tokens_usados) == 1

        # El token original debe estar consumido.
        token_original_db = db.scalars(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_original
            )
        ).first()

        assert token_original_db is not None
        assert token_original_db.used_at is not None

        # Solo debe existir un refresh token vigente.
        assert len(tokens_activos) == 1

        # El token vigente debe coincidir con la sesión.
        assert len(token_actual) == 1

        assert sesion_final.refresh_token_hash != hash_original

    finally:
        db.close()
        engine.dispose()
