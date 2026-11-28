
import { useState } from 'react'
import { iniciarSesion } from '../services/api'
import './Login.css'

function Login({ onLogin }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleSubmit = async (event) => {
    event.preventDefault()

    setError('')
    setLoading(true)

    try {
      const data = await iniciarSesion(email, password)
      onLogin(data.user)
    } catch (err) {
      setError(err.message || 'No fue posible iniciar sesión.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="login-page">
      <section className="login-card">
        <div className="login-brand">
          <div className="login-brand-icon">◆</div>
          <div>
            <h1>GCP-Auditor</h1>
            <span>SECURITY ANALYZER · 1.0</span>
          </div>
        </div>

        <div className="login-heading">
          <h2>Iniciar sesión</h2>
          <p>Accede a tu espacio de auditoría de seguridad.</p>
        </div>

        <form onSubmit={handleSubmit}>
          <label htmlFor="login-email">Correo electrónico</label>
          <input
            id="login-email"
            type="email"
            autoComplete="username"
            placeholder="usuario@ejemplo.com"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
            maxLength={254}
          />

          <label htmlFor="login-password">Contraseña</label>
          <input
            id="login-password"
            type="password"
            autoComplete="current-password"
            placeholder="Ingresa tu contraseña"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            maxLength={128}
          />

          {error && (
            <div className="login-error" role="alert">
              {error}
            </div>
          )}

          <button type="submit" disabled={loading}>
            {loading ? 'Verificando...' : 'Acceder'}
          </button>
        </form>

        <p className="login-footer">
          Acceso privado · Registro mediante invitación
        </p>
      </section>
    </main>
  )
}

export default Login
