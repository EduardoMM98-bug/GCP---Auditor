import os

import pytest

from seguridad.configuracion_local import configurar_jwt_escritorio


def test_genera_clave_en_primer_inicio(tmp_path, monkeypatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)

    clave = configurar_jwt_escritorio(tmp_path)

    archivo = tmp_path / ".jwt_secret"

    assert archivo.exists()
    assert len(clave) >= 32
    assert archivo.read_text(encoding="utf-8").strip() == clave
    assert os.environ["JWT_SECRET_KEY"] == clave


def test_reutiliza_clave_en_siguientes_inicios(tmp_path, monkeypatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)

    primera = configurar_jwt_escritorio(tmp_path)

    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)

    segunda = configurar_jwt_escritorio(tmp_path)

    assert primera == segunda


def test_respeta_clave_de_entorno(tmp_path, monkeypatch):
    clave = "clave_de_prueba_segura_de_32_caracteres"

    monkeypatch.setenv("JWT_SECRET_KEY", clave)

    resultado = configurar_jwt_escritorio(tmp_path)

    assert resultado == clave
    assert not (tmp_path / ".jwt_secret").exists()


def test_rechaza_clave_de_entorno_corta(tmp_path, monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "corta")

    with pytest.raises(RuntimeError):
        configurar_jwt_escritorio(tmp_path)


def test_rechaza_archivo_de_clave_invalido(tmp_path, monkeypatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)

    archivo = tmp_path / ".jwt_secret"
    archivo.write_text("corta", encoding="utf-8")

    with pytest.raises(RuntimeError):
        configurar_jwt_escritorio(tmp_path)


def test_no_sobrescribe_clave_existente(tmp_path, monkeypatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)

    archivo = tmp_path / ".jwt_secret"
    clave_original = "clave_original_de_prueba_con_longitud_suficiente"
    archivo.write_text(clave_original, encoding="utf-8")

    resultado = configurar_jwt_escritorio(tmp_path)

    assert resultado == clave_original
    assert archivo.read_text(encoding="utf-8") == clave_original
