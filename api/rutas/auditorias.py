
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, desc
from sqlalchemy.orm import Session

from api.dependencias import obtener_usuario_actual
from database.conexion import obtener_sesion
from database.modelos import Auditoria, HallazgoDB, Usuario


router = APIRouter(
    prefix="/auditorias",
    tags=["Auditorías"],
)


@router.get("")
def listar_auditorias(
    usuario: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(obtener_sesion),
):
    consulta = (
        select(Auditoria)
        .where(Auditoria.user_id == usuario.id)
        .order_by(desc(Auditoria.created_at))
    )

    auditorias = db.scalars(consulta).all()

    return {
        "total": len(auditorias),
        "auditorias": [
            {
                "id": auditoria.id,
                "source_filename": auditoria.source_filename,
                "total_rules": auditoria.total_rules,
                "total_findings": auditoria.total_findings,
                "critical_count": auditoria.critical_count,
                "high_count": auditoria.high_count,
                "medium_count": auditoria.medium_count,
                "low_count": auditoria.low_count,
                "created_at": auditoria.created_at.isoformat(),
            }
            for auditoria in auditorias
        ],
    }


@router.get("/{auditoria_id}")
def obtener_detalle_auditoria(
    auditoria_id: str,
    usuario: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(obtener_sesion),
):
    auditoria = db.scalar(
        select(Auditoria).where(
            Auditoria.id == auditoria_id,
            Auditoria.user_id == usuario.id,
        )
    )

    if auditoria is None:
        raise HTTPException(
            status_code=404,
            detail="Auditoría no encontrada.",
        )

    hallazgos = db.scalars(
        select(HallazgoDB)
        .where(HallazgoDB.audit_id == auditoria.id)
        .order_by(HallazgoDB.severidad)
    ).all()

    return {
        "id": auditoria.id,
        "source_filename": auditoria.source_filename,
        "total_rules": auditoria.total_rules,
        "total_findings": auditoria.total_findings,
        "critical_count": auditoria.critical_count,
        "high_count": auditoria.high_count,
        "medium_count": auditoria.medium_count,
        "low_count": auditoria.low_count,
        "created_at": auditoria.created_at.isoformat(),
        "hallazgos": [
            {
                "id": hallazgo.id,
                "recurso": hallazgo.recurso,
                "severidad": hallazgo.severidad,
                "titulo": hallazgo.titulo,
                "detalle": hallazgo.detalle,
                "remediacion": hallazgo.remediacion,
                "explicacion": hallazgo.explicacion,
                "impacto": hallazgo.impacto,
                "pasos_solucion": hallazgo.pasos_solucion,
                "ejemplo_configuracion": hallazgo.ejemplo_configuracion,
                "referencia": hallazgo.referencia,
            }
            for hallazgo in hallazgos
        ],
    }
