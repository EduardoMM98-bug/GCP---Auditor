
from contextlib import asynccontextmanager
from dataclasses import asdict
from urllib.parse import unquote

from fastapi import (
    FastAPI,
    HTTPException,
    Depends,
    Header,
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from api.esquemas import ReglaFirewall
from api.dependencias import (
    obtener_usuario_actual,
    verificar_csrf,
)
from api.rutas.autenticacion import (
    configuracion_cookies,
    router as autenticacion_router,
)
from api.rutas.auditorias import router as auditorias_router

from auditor.firewall import analizar_reglas
from database.conexion import obtener_sesion
from servicios.auditorias import guardar_auditoria


# ============================================================
# CICLO DE VIDA Y CONFIGURACIÓN DE LA API
# ============================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Valida la configuración de seguridad antes
    de iniciar el servicio.
    """

    configuracion_cookies()

    yield


app = FastAPI(
    title="GCP-Auditor",
    description=(
        "API para analizar reglas de firewall "
        "y detectar riesgos de seguridad."
    ),
    version="1.0.0",
    lifespan=lifespan,
)


# ============================================================
# CONFIGURACIÓN CORS
# ============================================================

ORIGENES_PERMITIDOS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "https://gcp-auditor.vercel.app",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGENES_PERMITIDOS,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=[
        "Content-Type",
        "X-CSRF-Token",
        "X-Source-Filename",
    ],
)


# ============================================================
# REGISTRO DE RUTAS
# ============================================================

app.include_router(autenticacion_router)
app.include_router(auditorias_router)


# ============================================================
# ENDPOINT PRINCIPAL
# ============================================================

@app.get("/")
def inicio():
    return {
        "mensaje": "GCP-Auditor API funcionando",
        "version": app.version,
        "documentacion": "/docs",
    }


# ============================================================
# ESTADO DEL SERVICIO
# ============================================================

@app.get("/health")
def verificar_estado():
    return {
        "estado": "activo",
        "servicio": "GCP-Auditor",
    }


# ============================================================
# ANÁLISIS DE REGLAS DE FIREWALL
# ============================================================

@app.post(
    "/firewall/analizar",
    summary="Analizar reglas de firewall",
    description=(
        "Analiza reglas de firewall y devuelve "
        "los riesgos de seguridad identificados."
    ),
    responses={
        400: {
            "description": "No se proporcionaron reglas."
        }
    },
)
def analizar_firewall(
    reglas: list[ReglaFirewall],
    usuario=Depends(obtener_usuario_actual),
    csrf: None = Depends(verificar_csrf),
    db: Session = Depends(obtener_sesion),
    source_filename: str | None = Header(
        default=None,
        alias="X-Source-Filename",
    ),
):
    # 1. Validar reglas
    if not reglas:
        raise HTTPException(
            status_code=400,
            detail="Debes proporcionar al menos una regla.",
        )

    # 2. Recuperar el nombre del archivo
    nombre_archivo = (
        unquote(source_filename).strip()
        if source_filename
        else None
    )

    if not nombre_archivo:
        nombre_archivo = None

    # 3. Convertir modelos Pydantic a diccionarios
    reglas_dict = [
        regla.model_dump(by_alias=True)
        for regla in reglas
    ]

    # 4. Ejecutar el motor de análisis
    hallazgos = analizar_reglas(reglas_dict)

    # 5. Convertir los hallazgos a diccionarios
    resultados = [
        asdict(hallazgo)
        for hallazgo in hallazgos
    ]

    # 6. Guardar auditoría y hallazgos
    auditoria = guardar_auditoria(
        db=db,
        usuario_id=usuario.id,
        total_reglas=len(reglas_dict),
        hallazgos=resultados,
        source_filename=nombre_archivo,
    )

    # 7. Construir reporte
    return {
        "id_auditoria": auditoria.id,
        "fecha_creacion": auditoria.created_at.isoformat(),
        "total_reglas_analizadas": len(reglas_dict),
        "total_hallazgos": len(resultados),
        "hallazgos": resultados,
    }
