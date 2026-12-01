
// ============================================================
// CONFIGURACIÓN
// ============================================================

export const API_URL = (
  import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
).replace(/\/+$/, '')

// ============================================================
// ESTADO DE AUTENTICACIÓN
// ============================================================

let csrfToken = null
let inicializacionCSRF = null
let renovacionEnCurso = null

// Permite identificar si otra petición ya renovó la sesión.
let versionAutenticacion = 0

function actualizarTokenCSRF(token) {
  csrfToken = token || null
}

export function limpiarTokenCSRF() {
  actualizarTokenCSRF(null)
}

// ============================================================
// ERRORES DE API
// ============================================================

export class ApiError extends Error {
  constructor(message, status = 0, code = null, detail = null) {
    super(message)

    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.detail = detail
  }
}

// ============================================================
// SOLICITUD HTTP
// ============================================================

async function solicitar(url, opciones = {}) {
  try {
    return await fetch(url, {
      ...opciones,
      credentials: 'include',
    })
  } catch (error) {
    if (error.name === 'AbortError') {
      throw error
    }

    throw new ApiError(
      `No se pudo conectar con el servidor (${API_URL}). Comprueba que FastAPI esté iniciado y que CORS esté configurado correctamente.`,
      0,
      'network_error',
      error.message
    )
  }
}

// ============================================================
// LECTURA DE RESPUESTAS
// ============================================================

async function leerRespuesta(response) {
  if (response.status === 204) {
    return null
  }

  const texto = await response.text()

  if (!texto) {
    return null
  }

  try {
    return JSON.parse(texto)
  } catch {
    throw new ApiError(
      'El servidor devolvió una respuesta que no contiene JSON válido.',
      response.status,
      'invalid_response',
      texto
    )
  }
}

// ============================================================
// NORMALIZACIÓN DE ERRORES
// ============================================================

function crearErrorApi(response, data) {
  const detail = data?.detail

  const code =
    detail && typeof detail === 'object'
      ? detail.code || null
      : null

  let message

  if (Array.isArray(detail)) {
    message = detail
      .map((item) => item.msg || 'Error de validación')
      .join('; ')
  } else if (typeof detail === 'string') {
    message = detail
  } else {
    message =
      detail?.message ||
      data?.mensaje ||
      'No se pudo completar la solicitud.'
  }

  return new ApiError(
    message,
    response.status,
    code,
    detail
  )
}

async function procesarRespuesta(response) {
  const data = await leerRespuesta(response)

  if (!response.ok) {
    throw crearErrorApi(response, data)
  }

  return data
}

// ============================================================
// INICIALIZACIÓN CSRF
// ============================================================

async function obtenerTokenCSRF() {
  if (csrfToken) {
    return csrfToken
  }

  // Evita inicializaciones simultáneas.
  if (!inicializacionCSRF) {
    inicializacionCSRF = (async () => {
      const response = await solicitar(
        `${API_URL}/auth/csrf`,
        {
          method: 'POST',
        }
      )

      const data = await procesarRespuesta(response)

      if (!data?.csrf_token) {
        throw new ApiError(
          'El servidor no proporcionó el token CSRF.',
          response.status,
          'csrf_missing'
        )
      }

      actualizarTokenCSRF(data.csrf_token)

      return csrfToken
    })().finally(() => {
      inicializacionCSRF = null
    })
  }

  return inicializacionCSRF
}

// ============================================================
// RENOVACIÓN DE SESIÓN
// ============================================================

async function renovarSesion() {
  // Si ya existe una renovación, reutilizarla.
  if (renovacionEnCurso) {
    return renovacionEnCurso
  }

  renovacionEnCurso = (async () => {
    try {
      const token = await obtenerTokenCSRF()

      const response = await solicitar(
        `${API_URL}/auth/refresh`,
        {
          method: 'POST',
          headers: {
            'X-CSRF-Token': token,
          },
        }
      )

      const data = await procesarRespuesta(response)

      if (!data?.csrf_token || !data?.user) {
        throw new ApiError(
          'La respuesta de renovación está incompleta.',
          response.status,
          'invalid_refresh_response'
        )
      }

      actualizarTokenCSRF(data.csrf_token)

      // Registrar la renovación exitosa.
      versionAutenticacion += 1

      return data
    } catch (error) {
      limpiarTokenCSRF()
      throw error
    }
  })().finally(() => {
    renovacionEnCurso = null
  })

  return renovacionEnCurso
}

// ============================================================
// PETICIONES AUTENTICADAS
// ============================================================

async function peticionAutenticada(
  endpoint,
  opciones = {},
  permitirRenovacion = true
) {
  const metodo = (opciones.method || 'GET').toUpperCase()

  // Capturar la versión antes de enviar la petición.
  const versionAntesDePeticion = versionAutenticacion

  const headers = new Headers(opciones.headers || {})

  // Los métodos que modifican información requieren CSRF.
  if (!['GET', 'HEAD', 'OPTIONS'].includes(metodo)) {
    const token = await obtenerTokenCSRF()

    headers.set('X-CSRF-Token', token)
  }

  const response = await solicitar(
    `${API_URL}${endpoint}`,
    {
      ...opciones,
      method: metodo,
      headers,
    }
  )

  const data = await leerRespuesta(response)

  const codigoError = data?.detail?.code

  const requiereRenovacion = [
    'access_token_expired',
    'authentication_required',
  ].includes(codigoError)

  if (
    !response.ok &&
    response.status === 401 &&
    permitirRenovacion &&
    requiereRenovacion
  ) {
    // Evitar una segunda rotación si otra petición
    // ya renovó la sesión mientras esta esperaba.
    if (versionAutenticacion === versionAntesDePeticion) {
      await renovarSesion()
    }

    // Reintentar una sola vez con las nuevas credenciales.
    return peticionAutenticada(
      endpoint,
      opciones,
      false
    )
  }

  if (!response.ok) {
    throw crearErrorApi(response, data)
  }

  return data
}

// ============================================================
// INICIAR SESIÓN
// ============================================================

export async function iniciarSesion(email, password) {
  // Obtener CSRF antes de enviar las credenciales.
  const token = await obtenerTokenCSRF()

  const response = await solicitar(
    `${API_URL}/auth/login`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': token,
      },
      body: JSON.stringify({
        email,
        password,
      }),
    }
  )

  const data = await procesarRespuesta(response)

  if (!data?.user || !data?.csrf_token) {
    throw new ApiError(
      'La respuesta de inicio de sesión está incompleta.',
      response.status,
      'invalid_login_response'
    )
  }

  actualizarTokenCSRF(data.csrf_token)

  // Registrar el establecimiento de una sesión.
  versionAutenticacion += 1

  return data
}

// ============================================================
// OBTENER USUARIO ACTUAL
// ============================================================

export async function obtenerUsuarioActual() {
  const data = await peticionAutenticada('/auth/me')

  if (data?.csrf_token) {
    actualizarTokenCSRF(data.csrf_token)
  }

  return data
}

// ============================================================
// CERRAR SESIÓN
// ============================================================

export async function cerrarSesion() {
  try {
    return await peticionAutenticada(
      '/auth/logout',
      {
        method: 'POST',
      }
    )
  } finally {
    // Limpiar el estado local independientemente
    // del resultado de la solicitud.
    limpiarTokenCSRF()

    versionAutenticacion += 1
  }
}

// ============================================================
// ANÁLISIS DE FIREWALL
// ============================================================

export async function analizarFirewall(
  reglas,
  sourceFilename = ''
) {
  if (!Array.isArray(reglas) || reglas.length === 0) {
    throw new Error(
      'Debes proporcionar una lista de reglas para analizar.'
    )
  }

  const headers = {
    'Content-Type': 'application/json',
  }

  if (sourceFilename?.trim()) {
    headers['X-Source-Filename'] = sourceFilename.trim()
  }

  return peticionAutenticada(
    '/firewall/analizar',
    {
      method: 'POST',
      headers,
      body: JSON.stringify(reglas),
    }
  )
}

// ============================================================
// HISTORIAL DE AUDITORÍAS
// ============================================================

export async function obtenerAuditorias() {
  return peticionAutenticada('/auditorias')
}

// ============================================================
// DETALLE DE AUDITORÍA
// ============================================================

export async function obtenerDetalleAuditoria(auditoriaId) {
  if (!auditoriaId) {
    throw new Error(
      'Se requiere el identificador de la auditoría.'
    )
  }

  return peticionAutenticada(
    `/auditorias/${encodeURIComponent(auditoriaId)}`
  )
}
