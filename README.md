# GCP-Auditor

**Herramienta de auditoría de seguridad para analizar reglas de firewall e identificar configuraciones potencialmente inseguras.**

GCP-Auditor es una aplicación para Windows con interfaz web local, backend en Python y motor de análisis de reglas de firewall. También contempla un despliegue autogestionado por organizaciones que administran su propia infraestructura.

> **Estado:** Beta — `v1.0.0-beta.1`

## Características
- Análisis de reglas de firewall mediante archivos JSON.
- Identificación de servicios administrativos expuestos, como SSH y RDP.
- Detección de puertos asociados a bases de datos.
- Identificación de reglas que permiten todos los protocolos.
- Análisis de puertos individuales y rangos.
- Generación de hallazgos y recomendaciones.
- Registro de auditorías e historial de resultados.
- Gestión de usuarios y autenticación.
- Interfaz web local integrada en la aplicación de escritorio.
- Exportación y consulta de resultados.

## Alcance y compatibilidad

El motor actual analiza reglas JSON que siguen la estructura de reglas de firewall de Google Cloud. Entre los campos contemplados se encuentran `name`, `direction`, `disabled`, `sourceRanges`, `allowed`, `IPProtocol` y `ports`.

**GCP-Auditor no es un analizador universal de firewalls.** La compatibilidad con otros fabricantes o formatos requiere adaptaciones específicas.

El análisis es estático: examina la configuración proporcionada. No comprueba por sí solo la conectividad efectiva, las rutas, las políticas externas, los controles compensatorios ni la exposición real de un servicio.

## Arquitectura
- **Frontend:** React y Vite.
- **Backend:** Python y FastAPI.
- **Validación:** Pydantic.
- **Persistencia:** SQLAlchemy y SQLite en escritorio; el despliegue servidor puede configurarse con una base de datos compatible.
- **Migraciones:** Alembic.
- **Autenticación:** JWT y contraseñas protegidas mediante Argon2.
- **Aplicación de escritorio:** Python y Tkinter.
- **Empaquetado:** PyInstaller e Inno Setup.

## Instalación en Windows
1. Abre la sección **Releases** del repositorio.
2. Descarga `GCP-Auditor-Setup-1.0.0-beta.1.exe`.
3. Ejecuta el instalador y completa el asistente.
4. Inicia GCP-Auditor desde el acceso directo.
5. Sigue las instrucciones para crear el administrador inicial cuando corresponda.

La aplicación de escritorio inicia un servicio local y abre la interfaz en el navegador predeterminado. El servicio de escritorio está destinado al uso local; no lo expongas directamente a redes externas.

Los datos persistentes del modo escritorio se almacenan en `Documents/GCP-Auditor_Data`. La desinstalación no equivale a eliminar los datos. Antes de borrar o modificar manualmente esa carpeta, realiza una copia de seguridad.

## Ejecución desde el código fuente

### Requisitos
- Python 3.12.
- Node.js y npm.
- Git.

### 1. Clonar
```bash
git clone https://github.com/EduardoMM98-bug/GCP---Auditor.git
cd GCP---Auditor
```

### 2. Crear entorno virtual
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Instalar dependencias Python
```powershell
pip install -r requirements.txt
```

### 4. Instalar y compilar frontend
```powershell
cd frontend
npm ci
npm run build
cd ..
```

### 5. Configurar entorno
Configura las variables requeridas por la modalidad seleccionada. No reutilices secretos de producción en pruebas y nunca publiques archivos `.env`, claves JWT, contraseñas o credenciales.

### 6. Ejecutar escritorio
```powershell
python desktop.py
```

El despliegue servidor es autogestionado: la organización debe preparar su entorno, base de datos, secretos, HTTPS, controles de acceso, respaldos y operación. No se proporciona alojamiento centralizado por parte del desarrollador. No despliegues el servidor en Internet sin completar y validar esa configuración.

## Pruebas
```powershell
python -m pytest -q
```
Algunas pruebas de integración requieren PostgreSQL configurado mediante `GCP_AUDITOR_TEST_DATABASE_URL`. No apuntes esa variable a producción.

## Seguridad y uso responsable
- Las contraseñas se almacenan mediante hash Argon2.
- La autenticación utiliza tokens JWT.
- El modo escritorio almacena sus datos localmente.
- Protege archivos de datos, secretos, sesiones y respaldos.
- En instalaciones servidor configura HTTPS, cookies seguras, controles de acceso, actualizaciones y respaldos.
- Analiza únicamente infraestructura propia o para la que tengas autorización.
- No incluyas información sensible real en ejemplos, incidencias o reportes públicos.

Estas características no constituyen una certificación ni garantizan que una instalación concreta esté configurada correctamente.

## Limitaciones de la beta
- El análisis depende del formato JSON admitido por el esquema actual.
- Los resultados dependen de la integridad y contexto de la información proporcionada.
- No realiza pruebas de penetración ni valida conectividad efectiva.
- No sustituye una auditoría integral, revisión manual ni controles operativos.
- La compatibilidad con otros formatos no está garantizada.
- La versión beta puede contener errores, incompatibilidades o cambios posteriores.

## Reportar problemas
Utiliza Issues: https://github.com/EduardoMM98-bug/GCP---Auditor/issues

No publiques contraseñas, tokens, claves privadas, direcciones IP sensibles, bases de datos ni información confidencial. Para vulnerabilidades, sigue `SECURITY.md`.

## Licencia y documentos
GCP-Auditor se distribuye bajo una licencia personalizada **source-available**. No es una licencia aprobada por la Open Source Initiative (OSI) ni debe describirse como software de código abierto en el sentido formal de esa organización.

Consulta `LICENSE`, `TERMS-AND-CONDITIONS.md`, `PRIVACY-POLICY.md`, `COMMERCIAL-LICENSE.md` y `THIRD-PARTY-NOTICES.md`. El uso comercial externo por terceros requiere autorización escrita conforme a `LICENSE`.

## Autor
**César Eduardo Morales Martínez**
Desarrollo de software y creación de GCP-Auditor.
GitHub: https://github.com/EduardoMM98-bug

---
**GCP-Auditor — v1.0.0-beta.1**
