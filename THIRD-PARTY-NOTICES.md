# Third-Party Notices

## GCP-Auditor — v1.0.0-beta.1

Este documento identifica componentes de terceros utilizados por GCP-Auditor y sus respectivas licencias.

Los componentes de terceros conservan sus derechos de autor y condiciones originales. La licencia personalizada de GCP-Auditor se aplica exclusivamente al material original del proyecto y no sustituye, limita ni modifica las licencias de terceros.

---

## 1. Componentes incluidos en la distribución de escritorio

Los siguientes componentes fueron identificados en el entorno de distribución o en el frontend compilado de esta versión.

| Componente | Versión identificada | Licencia |
|---|---:|---|
| React | 19.3.1 | MIT |
| React DOM | 19.3.1 | MIT |
| Scheduler | 0.28.0 | MIT |
| argon2-cffi | 25.1.0 | MIT |
| Click | 8.5.1 | BSD-3-Clause |
| cryptography | 50.0.2 | Apache-2.0 / BSD-3-Clause |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| OpenTelemetry API | 1.45.2 | Apache-2.0 |
| Pydantic | 2.14.4 | MIT |
| Tcl/Tk | Según distribución incluida | Licencia Tcl/Tk |

También se identificaron archivos de licencia dentro del directorio de distribución de PyInstaller para varios de estos componentes.

### Avisos específicos

- React, React DOM y Scheduler: Copyright (c) Meta Platforms, Inc. and affiliates.
- Tcl/Tk: conserva los avisos de copyright y condiciones incluidos en `_internal/_tk_data/license.terms`.
- Los componentes restantes conservan los avisos de sus respectivos titulares.

Los textos originales de licencia deben acompañar a la distribución cuando sus condiciones así lo requieran.

---

## 2. Dependencias del backend y del entorno servidor

Las siguientes bibliotecas forman parte de las dependencias identificadas del proyecto. Su inclusión efectiva depende del tipo de despliegue y del artefacto generado.

| Componente | Licencia identificada |
|---|---|
| FastAPI | MIT |
| Uvicorn | BSD-3-Clause |
| Pydantic | MIT |
| SQLAlchemy | MIT |
| Alembic | MIT |
| PyJWT | MIT |
| pwdlib | MIT |
| cryptography | Apache-2.0 / BSD-3-Clause |
| argon2-cffi | MIT |
| psycopg | LGPL-3.0-only |
| psycopg-binary | LGPL-3.0-only |

### Psycopg

Psycopg y psycopg-binary se mantienen como dependencias para los despliegues que utilizan PostgreSQL.

Se excluyeron del paquete de escritorio PyInstaller revisado para esta versión beta. Por tanto, no deben considerarse componentes incluidos en ese instalador.

Cualquier distribución de un artefacto que sí incluya estos componentes deberá cumplir las condiciones de LGPL-3.0-only aplicables a esa distribución.

---

## 3. Herramientas de desarrollo y compilación

Las siguientes herramientas se utilizan durante el desarrollo o la construcción del proyecto. Su presencia en el entorno de trabajo no implica que formen parte del instalador final.

| Componente | Licencia identificada |
|---|---|
| Vite | MIT |
| @vitejs/plugin-react | MIT |
| Oxlint | MIT |
| PyInstaller | GPLv2 con excepción especial |
| PyInstaller Hooks Contrib | Apache-2.0 / GPLv2, según los componentes y términos aplicables |

La licencia de una herramienta de desarrollo no sustituye las licencias de las bibliotecas que se incorporen al producto generado.

PyInstaller incluye una excepción especial en sus términos de licencia para los programas generados. Deben conservarse y respetarse los términos correspondientes.

---

## 4. Condiciones generales de redistribución

Las obligaciones concretas dependen de la licencia de cada componente.

- MIT: conservar los avisos de copyright y el texto de permiso.
- BSD: conservar los avisos, condiciones y descargos aplicables.
- Apache-2.0: cumplir las condiciones de redistribución, conservar avisos e incluir la licencia correspondiente.
- LGPL-3.0-only: respetar las obligaciones aplicables a la forma de distribución y vinculación.
- Tcl/Tk: conservar sus avisos y condiciones originales.

No debe interpretarse este documento como una autorización para ignorar las condiciones de las licencias de terceros.

---

## 5. Alcance y limitaciones del inventario

Este inventario se elaboró a partir de las dependencias identificadas en el entorno del proyecto y de los componentes detectados en la distribución de escritorio revisada.

No constituye una certificación legal ni garantiza que incluya todos los componentes transitivos de cualquier compilación futura.

Las versiones, dependencias y licencias pueden cambiar entre compilaciones. Antes de publicar una nueva versión se deberá revisar nuevamente el contenido real del artefacto distribuido.

---

## 6. Independencia de licencias

En caso de conflicto entre la licencia personalizada de GCP-Auditor y la licencia de un componente de terceros, prevalecen los derechos y obligaciones de la licencia de ese componente respecto de dicho componente.

La licencia personalizada de GCP-Auditor se aplica únicamente al material original del proyecto que sea propiedad de su titular.
