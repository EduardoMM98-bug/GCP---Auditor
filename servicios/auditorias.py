
from sqlalchemy import select, desc
from sqlalchemy.orm import Session

from database.modelos import Auditoria, HallazgoDB


def guardar_auditoria(
    db: Session,
    usuario_id: str,
    total_reglas: int,
    hallazgos: list[dict],
    source_filename: str | None = None,
) -> Auditoria:
    """
    Guarda una auditoría y todos sus hallazgos
    dentro de una misma transacción.
    """

    # 1. Contabilizar hallazgos por severidad.
    conteos = {
        "critica": 0,
        "alta": 0,
        "media": 0,
        "baja": 0,
    }

    for hallazgo in hallazgos:
        severidad = hallazgo.get("severidad", "").lower()

        if severidad in conteos:
            conteos[severidad] += 1

    # 2. Crear el registro principal.
    auditoria = Auditoria(
        user_id=usuario_id,
        source_filename=source_filename,
        total_rules=total_reglas,
        total_findings=len(hallazgos),
        critical_count=conteos["critica"],
        high_count=conteos["alta"],
        medium_count=conteos["media"],
        low_count=conteos["baja"],
    )

    try:
        db.add(auditoria)
        db.flush()

        # 3. Crear los registros de hallazgos.
        registros = []

        for hallazgo in hallazgos:
            registro = HallazgoDB(
                audit_id=auditoria.id,
                recurso=hallazgo["recurso"],
                severidad=hallazgo["severidad"],
                titulo=hallazgo["titulo"],
                detalle=hallazgo["detalle"],
                remediacion=hallazgo["remediacion"],
                explicacion=hallazgo.get("explicacion", ""),
                impacto=hallazgo.get("impacto", ""),
                pasos_solucion=hallazgo.get("pasos_solucion", []),
                ejemplo_configuracion=hallazgo.get(
                    "ejemplo_configuracion"
                ),
                referencia=hallazgo.get("referencia", ""),
            )

            registros.append(registro)

        db.add_all(registros)
        db.commit()
        db.refresh(auditoria)

        return auditoria

    except Exception:
        db.rollback()
        raise


def listar_auditorias_usuario(
    db: Session,
    usuario_id: str,
) -> list[Auditoria]:
    """
    Devuelve exclusivamente las auditorías
    pertenecientes al usuario indicado.
    """

    consulta = (
        select(Auditoria)
        .where(Auditoria.user_id == usuario_id)
        .order_by(desc(Auditoria.created_at))
    )

    return list(db.scalars(consulta).all())
