# Guía de contribución

Gracias por tu interés en contribuir a GCP-Auditor.

GCP-Auditor utiliza una licencia personalizada **source-available**. Antes de enviar una contribución, lee `LICENSE`, `THIRD-PARTY-NOTICES.md` y las condiciones de esta guía.

## 1. Antes de contribuir
- Revisa `README.md` y `LICENSE`.
- Consulta `THIRD-PARTY-NOTICES.md`.
- Comprueba si existe una incidencia relacionada.
- No publiques vulnerabilidades ni datos confidenciales.

## 2. Reportar errores

Incluye, cuando sea posible, versión, sistema operativo, modalidad (escritorio o servidor), pasos para reproducir, resultado esperado y obtenido, y mensajes de error después de eliminar secretos y datos sensibles.

No adjuntes bases de datos reales, contraseñas, tokens, claves privadas ni configuraciones confidenciales.

## 3. Proponer cambios

Describe el problema, comportamiento esperado, componentes afectados, riesgos de compatibilidad y pruebas realizadas. Se recomiendan cambios pequeños, enfocados y verificables.

## 4. Modificaciones y distribución

Las modificaciones privadas y la distribución se rigen por `LICENSE`. La publicación o redistribución pública independiente de versiones modificadas por terceros requiere autorización previa y expresa por escrito del titular.

Las propuestas para el proyecto oficial deben enviarse como parches o contribuciones sujetas a revisión. El titular puede aceptar, solicitar cambios o rechazar una propuesta.

## 5. Derechos sobre las contribuciones y aceptación

El colaborador conserva la titularidad de los derechos de autor sobre el código original que aporte.

Como condición para que una contribución sea incorporada al proyecto oficial, el colaborador debe aceptar expresamente que concede al titular de GCP-Auditor una licencia no exclusiva, mundial, perpetua, irrevocable y libre de regalías para revisar, probar, modificar, incorporar, combinar, preparar obras derivadas como parte de GCP-Auditor, reproducir, publicar y distribuir la contribución integrada en Versiones Oficiales, así como mantener y distribuir futuras Versiones Oficiales que la incluyan.

Esta autorización no transfiere la titularidad de la contribución. Tampoco concede al colaborador derechos para publicar una versión modificada independiente de GCP-Auditor, salvo autorización escrita conforme a `LICENSE`.

**Al enviar una contribución para su incorporación, el colaborador deberá incluir una declaración expresa de aceptación**, por ejemplo:

> Confirmo que he leído y acepto la sección 5 de CONTRIBUTING.md. Soy titular o cuento con autorización suficiente sobre el material que envío y concedo al titular de GCP-Auditor los derechos de uso descritos en dicha sección.

Si no acepta estas condiciones, no debe enviar el material para su incorporación al proyecto oficial.

El colaborador declara que tiene derecho a presentar la contribución y que, según su conocimiento, esta no infringe derechos de terceros. No envíes código de terceros sin contar con los derechos y autorizaciones necesarios.

## 6. Requisitos técnicos
- Mantén compatibilidad con las versiones soportadas.
- Incluye pruebas para cambios de comportamiento.
- Evita incorporar secretos o credenciales.
- No agregues dependencias innecesarias.
- Documenta cambios en configuración o migraciones.
- No debilites autenticación, autorización ni controles de seguridad.

## 7. Revisión

Las contribuciones pueden aceptarse, modificarse o rechazarse según su calidad, alcance, compatibilidad, seguridad y alineación con el proyecto. No se garantiza su aceptación ni un plazo de revisión.

## 8. Reportes de seguridad

No publiques vulnerabilidades explotables ni credenciales en incidencias públicas. Consulta `SECURITY.md`.
