# 🤖 GUÍA DE CONTEXTO RÁPIDO PARA MODELOS DE IA Y AGENTES

> **¡ATENCIÓN AGENTES Y ASISTENTES DE IA!**  
> Para optimizar el uso de contexto y **ahorrar tokens**, lee este archivo y los documentos en este directorio `/instrucciones` **ANTES** de recorrer o leer todo el código fuente desplegado en el proyecto. Contienen todo el estado arquitectónico, contratos, decisiones y tareas pendientes.

---

## 📌 ¿Qué es este Proyecto?

Este repositorio contiene la solución del **Grupo 3 (Carabobo)** para el **Hackathon Venezuela Innova 2026** (Comité Organizador Mincyt):
- **Nombre del Reto:** *Servicio Soberano de Autenticación Multifactorial basado en Tiempo (TOTP)*.
- **Objetivo Central:** Proveer un servicio independiente, seguro y soberano de generación y validación de códigos de un solo uso basados en tiempo (RFC 6238), diseñado para funcionar íntegramente en infraestructura nacional/propia, eliminando la dependencia de nubes o aplicaciones propietarias extranjeras (como Google Authenticator cloud u otros servicios privativos).

---

## 🗂️ Mapa de Archivos de este Directorio (`/instrucciones`)

Para entender cualquier aspecto sin gastar tokens inspeccionando archivos de código:

| Archivo | Contenido | Cuándo Leerlo |
| :--- | :--- | :--- |
| **`00-LEEME-PRIMERO-IA.md`** | Este archivo. Resumen ejecutivo, stack tecnológico y reglas de oro. | Siempre al iniciar una sesión. |
| **`01-ESTADO-DEL-PROYECTO.md`** | Estado actual de desarrollo, pruebas pasando (45/45) y brechas frente al PDF. | Para saber qué está listo y qué falta. |
| **`02-ARQUITECTURA-Y-TECNOLOGIAS.md`** | Explicación del motor desacoplado `motor-totp`, cifrado AES-256-GCM, DB libSQL y flujos. | Al tocar lógica interna o criptografía. |
| **`03-ROLES-Y-DIVISION-DEL-EQUIPO.md`** | División de los 5 integrantes del equipo y sus responsabilidades específicas. | Al coordinar tareas por persona o módulo. |
| **`04-FLUJO-GIT-Y-DESPLIEGUE.md`** | Gestión de ramas (`main`, `desarrollo`, `herrera`), comandos npm y cero conflictos. | Al hacer commits, pulls o ramas. |
| **`05-CHECKLIST-HACKATHON-MINCYT.md`** | Rúbrica de evaluación oficial de 100 puntos y tareas clave para puntaje máximo. | Para priorizar features que dan puntos. |
| **`06-GUIA-MERGE-Y-SINCRONIZACION-SIN-CONFLICTOS.md`** | Protocolo obligatorio de merge hacia `main` sin conflictos para todas las ramas. | Antes de integrar cualquier rama. |

---

## 🛠️ Stack Tecnológico Resumido

- **Lenguaje:** TypeScript 5+ / Node.js LTS (ESM nativo).
- **Motor Criptográfico Principal:** `motor-totp/` (Motor nativo puro RFC 6238 sin dependencias externas obligatorias, con soporte SHA-1, SHA-256 y SHA-512, Dynamic Truncation RFC 4226, soporte biométrico/NFC y parser de URIs `otpauth://`).
- **Cifrado en Reposo:** `node:crypto` AES-256-GCM con formato `iv:authTag:ciphertext` en Base64.
- **Base de Datos:** `@libsql/client` con SQLite local embebido (`file:./data/totp.db`), modo WAL y cero dependencia de servidores remotos.
- **Códigos de Respaldo:** 8 códigos de emergencia `XXXX-XXXX` protegidos con hash SHA-256 normalizado.
- **Testing:** `vitest` (9 suites de pruebas, **50 tests pasando al 100%**).
- **Interfaz Web:** Vanilla HTML5 + CSS3 + JS reactivo en `src/ui/index.html` servido por el mismo backend.

---

## ⚠️ Reglas No Negociables para IAs y Desarrolladores

1. **Lectura y Actualización Obligatoria:** En `main` y en cualquier rama, **CADA intervención debe comenzar leyendo estos archivos y finalizar actualizándolos con cada intervención y cada commit** (especialmente `01-ESTADO-DEL-PROYECTO.md`).
2. **Cero Secretos en Texto Plano:** Nunca guardar o loguear secretos TOTP sin cifrar. Se cifran con `CryptoService.encrypt()` usando AES-256-GCM.
3. **Anti-Replay Estricto:** Si un token ya fue usado en el paso actual (`step <= last_used_step`), rechazarlo inmediatamente con `REPLAY_DETECTED`.
4. **No Romper Tests Existentes:** Cada modificación debe mantener en verde los 50 tests (`npm test`).
5. **Merge Seguro:** Seguir estrictamente el protocolo de [`06-GUIA-MERGE-Y-SINCRONIZACION-SIN-CONFLICTOS.md`](./06-GUIA-MERGE-Y-SINCRONIZACION-SIN-CONFLICTOS.md).
