# Términos y condiciones de uso de GCP-Auditor

**Versión:** 1.0.0-beta.1
**Fecha:** 11 de diciembre de 2026

## 1. Identificación y aceptación

Estos términos describen las condiciones de acceso, instalación y utilización de GCP-Auditor (el "Software") y deben leerse junto con `LICENSE`.

El uso del Software está sujeto a la licencia y a la legislación aplicable. Cuando la legislación exija una manifestación expresa de aceptación, esta deberá recabarse por el mecanismo correspondiente. La descarga o instalación no elimina derechos irrenunciables de los usuarios ni sustituye los requisitos legales de consentimiento que resulten aplicables.

Si una persona no está de acuerdo con las condiciones aplicables, no debe utilizar el Software.

## 2. Naturaleza y finalidad

GCP-Auditor es una herramienta de análisis estático de configuraciones de reglas de firewall. Busca identificar configuraciones potencialmente riesgosas, presentar hallazgos y ofrecer recomendaciones técnicas.

La versión actual analiza reglas JSON que siguen la estructura definida por el proyecto y alineada con el esquema de reglas de firewall de Google Cloud.

El Software no es un firewall, no administra directamente el tráfico de red y no sustituye herramientas de seguridad, auditorías profesionales, pruebas de penetración ni mecanismos de supervisión de infraestructura.

## 3. Modalidades de funcionamiento

**Escritorio:** la aplicación se ejecuta localmente y utiliza una base de datos SQLite en el equipo donde se instala.

**Servidor autogestionado:** la organización prepara, instala y administra su propia aplicación, infraestructura y base de datos. Es responsable de su configuración, disponibilidad, respaldos, accesos y seguridad.

El desarrollador no proporciona alojamiento centralizado ni administra las instalaciones privadas de las organizaciones.

## 4. Usos autorizados

El uso está sujeto a `LICENSE`. Se permiten los usos personales, educativos, de investigación, laboratorio y los usos internos empresariales expresamente contemplados en dicha licencia.

El Uso Comercial Externo, la prestación de servicios a terceros y la redistribución pública de versiones modificadas requieren la autorización prevista en `LICENSE`.

## 5. Responsabilidades del usuario y de la organización

El usuario y la organización que despliega el Software son responsables de obtener autorización para analizar la infraestructura; procesar únicamente datos y archivos que estén facultados para utilizar; validar hallazgos; mantener actualizados los sistemas y dependencias; proteger credenciales, sesiones, bases de datos y respaldos; configurar HTTPS, controles de acceso y medidas de seguridad en instalaciones servidor; mantener copias de seguridad; y cumplir las leyes, contratos y políticas aplicables.

No se debe utilizar el Software para acceder sin autorización a sistemas o información de terceros.

## 6. Resultados y recomendaciones

Los resultados son análisis automatizados y orientativos. Una regla identificada como potencialmente riesgosa no necesariamente representa una vulnerabilidad explotable. La ausencia de hallazgos tampoco demuestra que una infraestructura sea segura.

Antes de modificar reglas, el usuario debe evaluar el contexto de red, la arquitectura, los controles compensatorios y los requisitos operativos.

## 7. Versión beta

La versión `1.0.0-beta.1` se distribuye para pruebas y evaluación. Puede contener errores, limitaciones, incompatibilidades o cambios posteriores. No se garantiza que todas las funciones estén libres de fallos ni que los resultados sean completos.

Se recomienda probarla en entornos controlados antes de utilizarla en operaciones críticas.

## 8. Disponibilidad y soporte

No se garantiza disponibilidad continua, soporte técnico permanente, mantenimiento de versiones anteriores ni un plazo específico de resolución de incidencias. Los canales de contacto y seguimiento se publican en el repositorio oficial.

## 9. Propiedad intelectual

El uso del Software no transfiere la titularidad del código ni concede derechos distintos de los establecidos en `LICENSE`. Los componentes de terceros conservan sus propias licencias y condiciones.

## 10. Garantías y responsabilidad

En la máxima medida permitida por la legislación aplicable, el Software se proporciona tal cual y según disponibilidad, sin garantías implícitas de comerciabilidad, idoneidad para un propósito particular o ausencia de errores.

No se garantiza que el Software detecte todas las configuraciones inseguras, evite incidentes o satisfaga requisitos regulatorios o de certificación.

En la máxima medida permitida por la legislación aplicable, el titular no será responsable por daños indirectos, pérdida de información, interrupción de operaciones o decisiones tomadas exclusivamente con base en los resultados del análisis. Esta disposición no excluye responsabilidades que legalmente no puedan limitarse.

## 11. Privacidad

El tratamiento de datos personales que el titular del proyecto reciba directamente se describe en `PRIVACY-POLICY.md`.

En instalaciones autogestionadas, la organización que determine las finalidades y medios del tratamiento será responsable de cumplir las obligaciones de privacidad que le correspondan y de informar a las personas titulares cuando proceda.

## 12. Modificaciones

Estos términos podrán actualizarse para reflejar cambios en el Software, su distribución o las obligaciones aplicables. La versión vigente se identificará mediante su fecha y número de versión en el repositorio oficial.

## 13. Legislación aplicable

Estos términos se interpretarán conforme a la legislación aplicable de los Estados Unidos Mexicanos, sin perjuicio de las normas imperativas y derechos irrenunciables que correspondan. Las controversias se resolverán ante las autoridades competentes conforme a las reglas legales aplicables.

## 14. Contacto

Las consultas sobre estos términos pueden dirigirse al canal de contacto publicado en el repositorio oficial de GCP-Auditor.
