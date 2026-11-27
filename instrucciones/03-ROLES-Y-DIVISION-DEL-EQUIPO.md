# 👥 ROLES DEL EQUIPO Y ASIGNACIÓN DE RESPONSABILIDADES

El desarrollo está organizado en **5 módulos independientes y desacoplados**, uno por cada integrante del equipo (Carabobo Grupo 3).

---

## 📋 Distribución de Roles

| Integrante | Rol / Módulo | Directorios / Archivos de Trabajo | Estado Actual | Tarea Prioritaria Siguiente |
| :--- | :--- | :--- | :---: | :--- |
| **👤 Integrante 1** | **Base de Datos & Persistencia** | `src/db/` (`client.ts`, `schema.sql`, `totp.repository.ts`) | 🟢 Completo | Añadir tabla `audit_logs` para registrar eventos de auditoría requeridos por el Mincyt. |
| **👤 Integrante 2** | **Núcleo Criptográfico & TOTP** | `src/core/` y `motor-totp/` | 🟢 Completo | Unificar `TotpService` con `TotpEngine` nativo y configurar algoritmos SHA-256 y SHA-512. |
| **👤 Integrante 3** | **API Backend REST & Seguridad** | `src/api/` (`routes/`, `middleware/`, `server.ts`) | 🟡 85% | Implementar emisión y validación de tokens firmados **JWT asimétricos** tras el login. |
| **👤 Integrante 4** | **Interfaz de Usuario (UX/UI)** | `src/ui/` (`index.html`, `services/qr.service.ts`) | 🟡 85% | Diseñar vista de Consola Administrativa (revocación de usuarios, visualización de auditoría). |
| **👤 Integrante 5** | **Seguridad, QA & Análisis Heurístico** | `tests/` y módulo heurístico | 🟡 80% | Desarrollar módulo heurístico local de detección de anomalías y corregir advertencias de `npm audit`. |

---

## 🤝 Contratos Compartidos entre Integrantes

Para evitar conflictos de desarrollo y garantizar que ningún cambio de un integrante rompa el trabajo de otro, **todas las interfaces compartidas residen en:**

📁 [src/types/auth.types.ts](file:///home/participante/Descargas/reto_otp/src/types/auth.types.ts):
- `UserTotpRecord`: Estructura de la fila en BD.
- `BackupCodeRecord`: Estructura de los códigos de respaldo.
- `TotpSetupResponse`: Respuesta al generar secreto y QR.
- `TotpVerifyRequest` & `TotpVerifyResult`: Entrada y salida al verificar token.
- `VerifyBackupCodeRequest` & `VerifyBackupCodeResult`: Entrada y salida al canjear respaldo.

📁 [motor-totp/types.ts](file:///home/participante/Descargas/reto_otp/motor-totp/types.ts):
- `ParsedOtpUri`: Estructura deserializada de una URI `otpauth://`.
- `TotpEngineConfig`: Configuración de dígitos, período, algoritmo y ventana.
- `CountdownInfo`: Estado del temporizador visual (segundos restantes y porcentaje).
