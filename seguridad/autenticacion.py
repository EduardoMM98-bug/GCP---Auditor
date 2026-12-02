
import hashlib
import os
import secrets

from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update, text
from sqlalchemy.orm import Session

from database.modelos import (
    RefreshToken,
    Sesion,
    Usuario,
    generar_uuid,
)

from seguridad.contrasenas import verificar_contrasena
from seguridad.tokens import crear_token_acceso


REFRESH_TOKEN_EXPIRE_DAYS = int(
    os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7")
)

REFRESH_REUSE_GRACE_SECONDS = int(
    os.getenv("REFRESH_REUSE_GRACE_SECONDS", "5")
)


if REFRESH_TOKEN_EXPIRE_DAYS <= 0:
    raise RuntimeError(
        "REFRESH_TOKEN_EXPIRE_DAYS debe ser positivo."
    )

if REFRESH_REUSE_GRACE_SECONDS < 0:
    raise RuntimeError(
        "REFRESH_REUSE_GRACE_SECONDS no puede ser negativo."
    )


def generar_hash_refresh(token: str) -> str:
    """Genera el hash SHA-256 de un refresh token."""

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def _normalizar_fecha(fecha: datetime) -> datetime:
    """Normaliza fechas SQLite a UTC."""

    if fecha.tzinfo is None:
        return fecha.replace(tzinfo=timezone.utc)

    return fecha.astimezone(timezone.utc)


def _token_dentro_de_gracia(
    used_at: datetime | None,
    ahora: datetime,
) -> bool:
    """Comprueba si el token fue consumido dentro de la tolerancia."""

    if used_at is None:
        return False

    if REFRESH_REUSE_GRACE_SECONDS == 0:
        return False

    fecha_uso = _normalizar_fecha(used_at)

    diferencia = (
        ahora - fecha_uso
    ).total_seconds()

    return (
        0 <= diferencia <= REFRESH_REUSE_GRACE_SECONDS
    )


def _revocar_sesion(
    db: Session,
    sesion: Sesion,
    ahora: datetime,
) -> None:
    """Revoca una sesión y todos sus refresh tokens activos."""

    sesion.revoked_at = ahora

    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.session_id == sesion.id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(
            revoked_at=ahora
        )
    )


def _procesar_reutilizacion(
    db: Session,
    registro_historico: RefreshToken,
    ahora: datetime,
) -> bool:
    """
    Procesa un refresh token que ya fue consumido.

    Dentro de la ventana de gracia:
        No revoca la sesión.

    Fuera de la ventana de gracia:
        Bloquea y revoca la sesión completa.

    Devuelve True si revocó la sesión.
    """

    if registro_historico.used_at is None:
        return False

    if _token_dentro_de_gracia(
        registro_historico.used_at,
        ahora,
    ):
        return False

    # Bloquear la sesión evita revocaciones concurrentes
    # mientras se procesa la reutilización del token.
    sesion_comprometida = db.scalar(
        select(Sesion)
        .where(
            Sesion.id == registro_historico.session_id
        )
        .with_for_update()
    )

    if (
        sesion_comprometida is not None
        and sesion_comprometida.revoked_at is None
    ):
        _revocar_sesion(
            db,
            sesion_comprometida,
            ahora,
        )

        return True

    return False


def autenticar_usuario(
    db: Session,
    email: str,
    contrasena: str,
) -> dict | None:
    """
    Valida las credenciales y registra una nueva sesión.

    Devuelve los tokens y los datos del usuario
    cuando la autenticación es correcta.
    """

    email_normalizado = email.strip().lower()

    usuario = db.scalar(
        select(Usuario).where(
            Usuario.email == email_normalizado
        )
    )

    if usuario is None:
        return None

    if not verificar_contrasena(
        contrasena,
        usuario.password_hash,
    ):
        return None

    if not usuario.is_active:
        return None

    session_id = generar_uuid()

    refresh_token = secrets.token_urlsafe(64)

    hash_refresh = generar_hash_refresh(
        refresh_token
    )

    ahora = datetime.now(timezone.utc)

    expiracion = ahora + timedelta(
        days=REFRESH_TOKEN_EXPIRE_DAYS
    )

    nueva_sesion = Sesion(
        id=session_id,
        user_id=usuario.id,
        refresh_token_hash=hash_refresh,
        expires_at=expiracion,
    )

    nuevo_registro_refresh = RefreshToken(
        session_id=session_id,
        token_hash=hash_refresh,
    )

    try:
        # 1. Insertar primero la sesión.
        db.add(nueva_sesion)

        # 2. Ejecutar el INSERT de la sesión.
        # Todavía no confirma la transacción.
        db.flush()

        # 3. Insertar el refresh token asociado.
        db.add(nuevo_registro_refresh)

        # 4. Confirmar ambas operaciones.
        db.commit()

    except Exception:
        db.rollback()
        raise

    token_acceso = crear_token_acceso(
        user_id=usuario.id,
        role=usuario.role,
        session_id=session_id,
    )

    return {
        "access_token": token_acceso,
        "refresh_token": refresh_token,
        "session_id": session_id,
        "token_type": "bearer",
        "user": {
            "id": usuario.id,
            "email": usuario.email,
            "role": usuario.role,
        },
    }


def renovar_sesion(
    db: Session,
    refresh_token: str,
) -> dict | None:
    """
    Valida y rota refresh tokens de forma serializada.

    SQLite:
        BEGIN IMMEDIATE bloquea las escrituras
        antes de consultar el estado de la sesión.

    PostgreSQL:
        SELECT FOR UPDATE bloquea la fila de sesión
        durante la renovación.

    Devuelve los nuevos tokens si la renovación es válida.
    """

    hash_actual = generar_hash_refresh(
        refresh_token
    )

    ahora = datetime.now(timezone.utc)

    try:
        # 1. Identificar el motor de base de datos.
        motor = db.get_bind().dialect.name

        if motor == "sqlite":
            # SQLite necesita bloquear antes de consultar.
            db.execute(
                text("BEGIN IMMEDIATE")
            )

        elif motor != "postgresql":
            raise RuntimeError(
                f"Motor de base de datos no soportado: {motor}"
            )

        # 2. Buscar y bloquear la sesión que posee el token.
        sesion = db.scalar(
            select(Sesion)
            .where(
                Sesion.refresh_token_hash == hash_actual
            )
            .with_for_update()
        )

        # 3. El token ya no es el actual.
        if sesion is None:

            registro_historico = db.scalar(
                select(RefreshToken).where(
                    RefreshToken.token_hash == hash_actual
                )
            )

            # Token desconocido.
            if registro_historico is None:
                db.commit()
                return None

            # Token conocido que ya fue consumido.
            if registro_historico.used_at is not None:
                _procesar_reutilizacion(
                    db,
                    registro_historico,
                    ahora,
                )

            db.commit()
            return None

        # 4. Comprobar si la sesión está revocada.
        if sesion.revoked_at is not None:
            db.commit()
            return None

        # 5. Comprobar expiración.
        expiracion = _normalizar_fecha(
            sesion.expires_at
        )

        if expiracion <= ahora:
            _revocar_sesion(
                db,
                sesion,
                ahora,
            )

            db.commit()
            return None

        # 6. Comprobar que el usuario siga activo.
        usuario = db.scalar(
            select(Usuario).where(
                Usuario.id == sesion.user_id
            )
        )

        if usuario is None or not usuario.is_active:
            _revocar_sesion(
                db,
                sesion,
                ahora,
            )

            db.commit()
            return None

        # 7. Buscar el registro histórico del token actual.
        registro_actual = db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_actual,
                RefreshToken.session_id == sesion.id,
            )
        )

        # 8. Generar el nuevo refresh token.
        nuevo_refresh_token = secrets.token_urlsafe(64)

        nuevo_hash = generar_hash_refresh(
            nuevo_refresh_token
        )

        # 9. Actualizar el token actual de la sesión.
        resultado = db.execute(
            update(Sesion)
            .where(
                Sesion.id == sesion.id,
                Sesion.refresh_token_hash == hash_actual,
                Sesion.revoked_at.is_(None),
            )
            .values(
                refresh_token_hash=nuevo_hash
            )
        )

        # Si no se actualizó exactamente una sesión,
        # se cancela la operación.
        if resultado.rowcount != 1:
            db.rollback()
            return None

        # 10. Marcar el token anterior como consumido.
        if registro_actual is None:

            # Compatibilidad con sesiones anteriores
            # que no tengan historial de refresh tokens.
            registro_actual = RefreshToken(
                session_id=sesion.id,
                token_hash=hash_actual,
                used_at=ahora,
            )

            db.add(registro_actual)

        else:
            registro_actual.used_at = ahora

        # 11. Registrar el nuevo refresh token.
        nuevo_registro = RefreshToken(
            session_id=sesion.id,
            token_hash=nuevo_hash,
        )

        db.add(nuevo_registro)

        # 12. Confirmar la rotación completa.
        db.commit()

        # 13. Generar el nuevo JWT de acceso.
        nuevo_access_token = crear_token_acceso(
            user_id=usuario.id,
            role=usuario.role,
            session_id=sesion.id,
        )

        return {
            "access_token": nuevo_access_token,
            "refresh_token": nuevo_refresh_token,
            "session_id": sesion.id,
            "token_type": "bearer",
            "user": {
                "id": usuario.id,
                "email": usuario.email,
                "role": usuario.role,
            },
        }

    except Exception:
        db.rollback()
        raise
