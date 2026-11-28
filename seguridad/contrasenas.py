
from pwdlib import PasswordHash

# Configuramos Argon2id como algoritmo de hashing.
password_hasher = PasswordHash.recommended()


def generar_hash(contrasena: str) -> str:
    """
    Genera un hash seguro a partir de una contraseña.
    """
    return password_hasher.hash(contrasena)


def verificar_contrasena(
    contrasena: str,
    hash_guardado: str
) -> bool:
    """
    Comprueba si una contraseña coincide con su hash.
    """
    return password_hasher.verify(contrasena, hash_guardado)