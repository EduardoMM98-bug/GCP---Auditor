
import sqlite3

import pytest

import desktop


def crear_db_temporal(ruta, version="d2cb5a888972", tablas=None):
    if tablas is None:
        tablas = desktop.TABLAS_ESPERADAS

    with sqlite3.connect(ruta) as conexion:
        for tabla in tablas:
            conexion.execute(
                f'CREATE TABLE "{tabla}" (id TEXT)'
            )

        if version is not None:
            conexion.execute(
                """
                CREATE TABLE alembic_version (
                    version_num VARCHAR(32) NOT NULL
                )
                """
            )
            conexion.execute(
                "INSERT INTO alembic_version VALUES (?)",
                (version,),
            )


def test_base_inexistente_devuelve_false(tmp_path, monkeypatch):
    ruta = tmp_path / "nueva.db"
    monkeypatch.setattr(desktop, "RUTA_DB", ruta)

    assert desktop.inspeccionar_base_existente() is False


def test_base_valida_se_reconoce(tmp_path, monkeypatch):
    ruta = tmp_path / "valida.db"
    crear_db_temporal(ruta)

    monkeypatch.setattr(desktop, "RUTA_DB", ruta)

    assert desktop.inspeccionar_base_existente() is True


def test_base_sin_alembic_version_se_rechaza(tmp_path, monkeypatch):
    ruta = tmp_path / "sin_version.db"

    crear_db_temporal(
        ruta,
        version=None,
    )

    monkeypatch.setattr(desktop, "RUTA_DB", ruta)

    with pytest.raises(RuntimeError, match="alembic_version"):
        desktop.inspeccionar_base_existente()


def test_version_incorrecta_se_rechaza(tmp_path, monkeypatch):
    ruta = tmp_path / "version_incorrecta.db"

    crear_db_temporal(
        ruta,
        version="version_desconocida",
    )

    monkeypatch.setattr(desktop, "RUTA_DB", ruta)

    with pytest.raises(RuntimeError, match="versión"):
        desktop.inspeccionar_base_existente()


def test_tablas_faltantes_se_rechazan(tmp_path, monkeypatch):
    ruta = tmp_path / "tablas_faltantes.db"

    tablas = desktop.TABLAS_ESPERADAS - {"refresh_tokens"}

    crear_db_temporal(
        ruta,
        tablas=tablas,
    )

    monkeypatch.setattr(desktop, "RUTA_DB", ruta)

    with pytest.raises(RuntimeError, match="Faltan tablas"):
        desktop.inspeccionar_base_existente()
