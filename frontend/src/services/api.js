
export const API_URL =
  import.meta.env.VITE_API_URL || 'http://localhost:8000'

// --------------------------------------------------
// TOKEN CSRF
// --------------------------------------------------

function obtenerTokenCSRF() {
  const cookie = document.cookie
    .split('; ')
    .find((item) => item.startsWith('csrf_token='))

  return cookie
    ? decodeURIComponent(cookie.split('=').slice(1).join('='))
    : null
}

// --------------------------------------------------
// PROCESAR RESPUESTAS
// --------------------------------------------------

async function procesarRespuesta(response) {
  let data

  try {
    data = await response.json()
  } catch {
    throw new Error('El servidor devolvió una respuesta no válida.')
  }

  if (!response.ok) {
    const detail = data.detail

    const message = Array.isArray(detail)
      ? detail.map((item) => item.msg || 'Error de validación').join('; ')
      : typeof detail === 'string'
        ? detail
        : data.mensaje || 'No se pudo completar la solicitud.'

    throw new Error(message)
  }

  return data
}

// --------------------------------------------------
// INICIAR SESIÓN
// --------------------------------------------------

export async function iniciarSesion(email, password) {
  const response = await fetch(`${API_URL}/auth/login`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ email, password }),
  })

  return procesarRespuesta(response)
}

// --------------------------------------------------
// OBTENER USUARIO AUTENTICADO
// --------------------------------------------------

export async function obtenerUsuarioActual() {
  const response = await fetch(`${API_URL}/auth/me`, {
    method: 'GET',
    credentials: 'include',
  })

  return procesarRespuesta(response)
}

// --------------------------------------------------
// EJECUTAR ANÁLISIS DE FIREWALL
// --------------------------------------------------

export async function analizarFirewall(reglas, sourceFilename = '') {
  const csrfToken = obtenerTokenCSRF()

  if (!csrfToken) {
    throw new Error(
      'No se encontró el token de seguridad. Inicia sesión nuevamente.'
    )
  }

  if (!Array.isArray(reglas) || reglas.length === 0) {
    throw new Error('Debes proporcionar una lista de reglas para analizar.')
  }

  const headers = {
    'Content-Type': 'application/json',
    'X-CSRF-Token': csrfToken,
  }

  if (sourceFilename?.trim()) {
    headers['X-Source-Filename'] = encodeURIComponent(
      sourceFilename.trim()
    )
  }

  const response = await fetch(`${API_URL}/firewall/analizar`, {
    method: 'POST',
    credentials: 'include',
    headers,
    body: JSON.stringify(reglas),
  })

  return procesarRespuesta(response)
}

// --------------------------------------------------
// OBTENER HISTORIAL DE AUDITORÍAS
// --------------------------------------------------

export async function obtenerAuditorias() {
  const response = await fetch(`${API_URL}/auditorias`, {
    method: 'GET',
    credentials: 'include',
  })

  return procesarRespuesta(response)
}

// --------------------------------------------------
// OBTENER DETALLE DE UNA AUDITORÍA
// --------------------------------------------------

export async function obtenerDetalleAuditoria(auditoriaId) {
  if (!auditoriaId) {
    throw new Error('Se requiere el identificador de la auditoría.')
  }

  const response = await fetch(
    `${API_URL}/auditorias/${encodeURIComponent(auditoriaId)}`,
    {
      method: 'GET',
      credentials: 'include',
    }
  )

  return procesarRespuesta(response)
}
