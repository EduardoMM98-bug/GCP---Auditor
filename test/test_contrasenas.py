
from seguridad.contrasenas import (
    generar_hash,
    verificar_contrasena
)


def test_generar_hash():
    contrasena = "PruebaSegura_2026!"

    hash_generado = generar_hash(contrasena)

    assert hash_generado != contrasena
    assert hash_generado.startswith("$argon2id$")


def test_verificar_contrasena_correcta():
    contrasena = "PruebaSegura_2026!"
    hash_generado = generar_hash(contrasena)

    assert verificar_contrasena(contrasena, hash_generado) is True


def test_rechazar_contrasena_incorrecta():
    hash_generado = generar_hash("PruebaSegura_2026!")

    assert verificar_contrasena(
        "ContrasenaIncorrecta",
        hash_generado
    ) is False


def test_hashes_diferentes_para_misma_contrasena():
    contrasena = "PruebaSegura_2026!"

    hash_1 = generar_hash(contrasena)
    hash_2 = generar_hash(contrasena)

    assert hash_1 != hash_2
