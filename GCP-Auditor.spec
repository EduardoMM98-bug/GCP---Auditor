

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules


# ============================================================
# DIRECTORIO RAIZ E ICONO
# ============================================================

ROOT = Path.cwd()

ICONO = ROOT / "assets" / "GCP-Auditor.ico"

if not ICONO.exists():
    raise FileNotFoundError(
        f"No se encontró el icono: {ICONO}"
    )


# ============================================================
# ARCHIVOS Y RECURSOS
# ============================================================

datas = [
    (str(ROOT / "alembic.ini"), "."),
]

# Frontend compilado
frontend_dist = ROOT / "frontend" / "dist"

if not (frontend_dist / "index.html").exists():
    raise FileNotFoundError(
        f"No se encontró el frontend compilado: {frontend_dist}"
    )

datas.append(
    (str(frontend_dist), "frontend/dist")
)

# Migraciones
migraciones = ROOT / "database" / "migraciones"

if not migraciones.exists():
    raise FileNotFoundError(
        f"No se encontró el directorio de migraciones: {migraciones}"
    )

datas.append(
    (str(migraciones), "database/migraciones")
)


# ============================================================
# IMPORTACIONES
# ============================================================

hiddenimports = [
    "desktop",
    "crear_admin",

    # Interfaz gráfica
    "tkinter",
    "tkinter.ttk",
    "tkinter.messagebox",

    # API
    "api",
    "api.main",
    "api.rutas",
    "api.rutas.autenticacion",
    "api.esquemas",

    # Base de datos
    "database",
    "database.conexion",
    "database.modelos",
    "database.migraciones",

    # Seguridad
    "seguridad",
    "seguridad.configuracion_local",
    "seguridad.contrasenas",

    # Auditor
    "auditor",
    "auditor.firewall",

    # Uvicorn
    "uvicorn",
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",

    # Dependencias
    "alembic",
    "sqlalchemy",
    "pwdlib",
    "jwt",
]

# Dependencias con importaciones dinámicas
hiddenimports += collect_submodules("uvicorn")
hiddenimports += collect_submodules("alembic")
hiddenimports += collect_submodules("sqlalchemy")
hiddenimports += collect_submodules("pwdlib")
hiddenimports += collect_submodules("argon2")


# ============================================================
# ANALISIS
# ============================================================

a = Analysis(
    ["desktop.py"],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],

    # Dependencias excluidas exclusivamente del escritorio
    excludes=[
        "pytest",
        "psycopg",
        "psycopg_binary",
        "psycopg_c",
    ],

    noarchive=False,
    optimize=0,
)


# ============================================================
# PYTHON BYTECODE
# ============================================================

pyz = PYZ(a.pure)


# ============================================================
# EJECUTABLE
# ============================================================

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="GCP-Auditor",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=True,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICONO),
    contents_directory="_internal",
)


# ============================================================
# DISTRIBUCION
# ============================================================

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="GCP-Auditor",
)
